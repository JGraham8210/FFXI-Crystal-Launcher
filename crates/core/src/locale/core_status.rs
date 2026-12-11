//! Dynamic snapshot-boundary translators and typed enum label localizers.
//!
//! Keeps internal `Engine` state (`LiveSession.status_text`, `UpdateJobProgress.step`, etc.)
//! in canonical English so logic guards (`starts_with("Next OTP")`, `starts_with("Updating")`,
//! `contains("maintenance")`) never break while `Engine::snapshot()` emits clean Japanese live.

use super::{is_japanese, t};
use crate::discord::DiscordStatus;
use crate::engine::PadPreset;
use crate::gamepad::ffxi_slot_label;
use crate::pol::{FriendEntry, FriendStatus, MailFolder, PresenceMode};
use crate::prereqs::PrereqComponent;
use crate::updater::InstallUpdateStatus;
use crystal_ipc::{
    AnisoMode, AssetPoolSize, EcoMode, EcoRuntimeState, GraphicsWrapper, HookLayer, NativeFpsMode,
    Region,
};

// ─── Typed Enum Label Helpers ────────────────────────────────────────────────

pub fn presence_label(mode: PresenceMode) -> &'static str {
    t(mode.label())
}

pub fn friend_status_label(status: FriendStatus) -> &'static str {
    t(status.label())
}

pub fn friend_subtitle(friend: &FriendEntry) -> String {
    let raw = friend.subtitle();
    if !is_japanese() {
        return raw;
    }
    match raw.as_str() {
        "FINAL FANTASY XI" => "FINAL FANTASY XI".into(),
        "PlayOnline" => "プレイオンライン".into(),
        "Away" => "離席中".into(),
        "Offline" => "オフライン".into(),
        "Waiting for PlayOnline status" => "プレイオンラインの状態取得待ち".into(),
        _ => raw,
    }
}

pub fn mail_folder_label(folder: MailFolder) -> &'static str {
    t(folder.label())
}

pub fn install_update_label(status: &InstallUpdateStatus) -> String {
    let raw = status.short_label();
    if !is_japanese() {
        return raw;
    }
    match raw.as_str() {
        "Not checked" => "未確認".into(),
        "Checking…" => "確認中…".into(),
        "Up to date" => "最新".into(),
        "Update available (POL + FFXI)" => "更新あり（POL + FFXI）".into(),
        "PlayOnline update available" => "プレイオンラインの更新あり".into(),
        "FFXI update available" => "FFXI の更新あり".into(),
        "Update available" => "更新あり".into(),
        "Check failed" => "確認失敗".into(),
        _ => raw,
    }
}

pub fn prereq_title(comp: PrereqComponent) -> &'static str {
    t(comp.title())
}

pub fn prereq_action_label(comp: PrereqComponent) -> &'static str {
    t(comp.action_label())
}

pub fn slot_action_label(slot: usize) -> &'static str {
    t(ffxi_slot_label(slot))
}

pub fn pad_preset_label(preset: PadPreset) -> &'static str {
    t(preset.label())
}

pub fn region_label(region: Region) -> &'static str {
    t(region.label())
}

pub fn eco_mode_label(mode: EcoMode) -> &'static str {
    t(mode.label())
}

pub fn eco_state_short_label(state: EcoRuntimeState) -> &'static str {
    t(state.short_label())
}

pub fn hook_layer_label(hook: HookLayer) -> &'static str {
    t(hook.label())
}

pub fn graphics_wrapper_label(wrapper: GraphicsWrapper) -> &'static str {
    t(wrapper.label())
}

pub fn asset_pool_label(size: AssetPoolSize) -> &'static str {
    t(size.label())
}

pub fn asset_pool_short_label(size: AssetPoolSize) -> &'static str {
    if !is_japanese() {
        return size.short_label();
    }
    match size {
        AssetPoolSize::Stock => "標準 192 MiB",
        AssetPoolSize::Mb512 => "512 MiB",
        AssetPoolSize::Gb1 => "1 GiB",
    }
}

pub fn native_fps_label(mode: NativeFpsMode) -> &'static str {
    t(mode.label())
}

pub fn native_fps_short_label(mode: NativeFpsMode) -> &'static str {
    t(mode.short_label())
}

pub fn aniso_mode_label(mode: AnisoMode) -> &'static str {
    t(mode.label())
}

pub fn translate_discord_status(status: DiscordStatus) -> &'static str {
    t(status.label())
}

// ─── Dynamic Snapshot-Boundary Translators ───────────────────────────────────

pub fn translate_backup_kind(raw: &str) -> String {
    if !is_japanese() {
        return raw.to_string();
    }
    match raw {
        "Manual" => "手動".into(),
        "Before update" => "更新前自動".into(),
        "Before restore" => "復元前保護".into(),
        _ => raw.to_string(),
    }
}

pub fn translate_status_text(raw: &str) -> String {
    if !is_japanese() {
        return raw.to_string();
    }
    let exact = match raw {
        "Ready" => Some("準備完了"),
        "Starting" => Some("起動中"),
        "Starting game" => Some("ゲーム起動中"),
        "Signing in" => Some("サインイン中"),
        "Authenticating…" => Some("認証中…"),
        "Waiting for OTP window" => Some("OTP更新待ち"),
        "Auto-OTP sent" => Some("自動OTP送信済"),
        "One-time code" => Some("ワンタイム入力"),
        "Signed in" => Some("サインイン済み"),
        "PlayOnline" => Some("プレイオンライン"),
        "Loading FFXI" => Some("FFXI 読込中"),
        "Lobby" => Some("ロビー接続中"),
        "Confirming" => Some("ログイン確認中"),
        "In game" => Some("プレイ中"),
        "In game (detected)" => Some("プレイ中（検出）"),
        "Disconnected" => Some("切断"),
        "Signing out" => Some("サインアウト中"),
        "Shutting down…" => Some("終了中…"),
        "Stopped" => Some("停止"),
        "Working" => Some("処理中"),
        "Connected" => Some("接続済み"),
        "Updating…" => Some("更新中…"),
        "Checking for updates…" => Some("更新を確認中…"),
        "Host error" => Some("ホストエラー"),
        "Enter server host first" => Some("サーバーホスト未入力"),
        "Save server login first" => Some("ログイン情報未保存"),
        "Invalid login format" => Some("ログイン形式エラー"),
        "TLS cert mismatch" => Some("TLS証明書不一致"),
        "Login rejected" => Some("ログイン拒否"),
        "Server version mismatch" => Some("サーバー版数不一致"),
        "Enable TLS for remote host" => Some("リモート接続はTLS必須"),
        "Cannot resolve server" => Some("サーバー解決不可"),
        "TLS handshake failed" => Some("TLS接続失敗"),
        "Auth rejected" => Some("認証拒否"),
        "Server unreachable" => Some("サーバー応答なし"),
        _ => None,
    };
    if let Some(ja) = exact {
        return ja.into();
    }
    if let Some(secs) = raw.strip_prefix("Next OTP in ").and_then(|s| s.strip_suffix('s')) {
        return format!("{secs}秒後に次のOTP");
    }
    if let Some(slot) = raw.strip_prefix("Character slot ") {
        return format!("スロット {slot} 選択中");
    }
    if let Some(attempt) = raw.strip_prefix("Retrying (").and_then(|s| s.strip_suffix(')')) {
        return format!("再試行中 ({attempt})");
    }
    if let Some(tool) = raw.strip_prefix("Updating ").and_then(|s| s.strip_suffix('…')) {
        return format!("{tool} を更新中…");
    }
    if let Some(name) = raw
        .strip_prefix("Install ")
        .and_then(|s| s.strip_suffix(" in Settings -> Graphics"))
    {
        return format!("設定 → グラフィックで {name} を導入");
    }
    if let Some(rest) = raw.strip_prefix("Crashed: ") {
        return format!("異常終了: {}", translate_status_text(rest));
    }
    if let Some(code) = raw.strip_prefix("Exited (").and_then(|s| s.strip_suffix(')')) {
        return format!("終了 (コード {code})");
    }
    raw.to_string()
}

pub fn translate_job_step(raw: &str) -> String {
    if !is_japanese() {
        return raw.to_string();
    }
    let exact = match raw {
        "Starting file verification…" => Some("ファイルの整合性確認を開始中…"),
        "Verification finished" => Some("ファイル確認が完了しました"),
        "Verification complete" => Some("ファイル確認が完了しました"),
        "Verification cancelled" => Some("ファイル確認を中止しました"),
        "Verify failed" => Some("ファイル確認に失敗しました"),
        "Connecting to PlayOnline patch server…" => Some("プレイオンライン パッチサーバーへ接続中…"),
        "Update complete" => Some("アップデートが完了しました"),
        "Update cancelled" => Some("アップデートを中止しました"),
        "Update failed" => Some("アップデートに失敗しました"),
        "Patching…" => Some("パッチ適用中…"),
        "Up to date" => Some("最新バージョンです"),
        "Starting download…" => Some("ダウンロードを開始中…"),
        "Download paused" => Some("ダウンロードを一時停止しました"),
        "Download cancelled" => Some("ダウンロードを中止しました"),
        "Download failed" => Some("ダウンロードに失敗しました"),
        "Starting extraction…" => Some("アーカイブの展開を開始中…"),
        "Extracting official FXPK/LZMS archive…" => Some("公式 FXPK/LZMS アーカイブを展開中…"),
        "Extraction complete" => Some("展開が完了しました"),
        "Extraction cancelled" => Some("展開を中止しました"),
        "Extraction failed" => Some("展開に失敗しました"),
        "Launching setup…" => Some("公式セットアップを起動中…"),
        "Official PlayOnline & FFXI setup running…" => Some("公式プレイオンライン & FFXI セットアップを実行中…"),
        "Official setup completed" => Some("公式セットアップが完了しました"),
        "Setup launch failed" => Some("セットアップの起動に失敗しました"),
        "Cancelled" => Some("中止しました"),
        "Starting Windower 4 download…" => Some("Windower 4 のダウンロードを開始中…"),
        "Windower 4 download failed" => Some("Windower 4 のダウンロードに失敗しました"),
        "Preparing Linux Windower deps (.NET 4.8)…" => Some("Linux 用 Windower 依存環境 (.NET 4.8) を準備中…"),
        "Linux Windower deps already installed" => Some("Linux 用 Windower 依存環境は導入済みです"),
        "Linux deps install cancelled" => Some("Linux 依存環境の導入を中止しました"),
        "Linux deps install failed" => Some("Linux 依存環境の導入に失敗しました"),
        "Launching Windower.exe…" => Some("Windower.exe を起動中…"),
        "Windower 4 updater running…" => Some("Windower 4 アップデーターを実行中…"),
        "Hook.dll downloaded — close Windower when finished" => Some("Hook.dll 取得完了 — 完了したら Windower を閉じてください"),
        "Windower updater cancelled" => Some("Windower アップデーターを中止しました"),
        "Could not launch Windower.exe" => Some("Windower.exe を起動できませんでした"),
        "Starting Ashita v4 download…" => Some("Ashita v4 のダウンロードを開始中…"),
        "Ashita v4 install failed" => Some("Ashita v4 の導入に失敗しました"),
        "Preparing Windower 4 update…" => Some("Windower 4 の更新を準備中…"),
        "Checking Windower 4 manifest…" => Some("Windower 4 のマニフェストを確認中…"),
        "Preparing Ashita v4 update…" => Some("Ashita v4 の更新を準備中…"),
        "Checking Ashita v4 repository…" => Some("Ashita v4 のリポジトリを確認中…"),
        "Starting dgVoodoo2 download…" => Some("dgVoodoo2 のダウンロードを開始中…"),
        "dgVoodoo2 install failed" => Some("dgVoodoo2 の導入に失敗しました"),
        "Starting XIris download…" => Some("XIris のダウンロードを開始中…"),
        "XIris install failed" => Some("XIris の導入に失敗しました"),
        "Importing existing XIris…" => Some("既存の XIris を取り込み中…"),
        "XIris import failed" => Some("XIris の取り込みに失敗しました"),
        "Installed" => Some("導入完了"),
        "No patch.txt manifest found — run Update to sync from PlayOnline" => {
            Some("patch.txt が見つかりません —「今すぐ更新」で公式サーバーと同期してください")
        }
        "No local patch.txt found yet — use Update now to fetch official files." => {
            Some("ローカルに patch.txt がまだありません —「今すぐ更新」で公式ファイルを取得してください。")
        }
        "FFXiMain.dll not found in installation folder." => {
            Some("インストール先フォルダーに FFXiMain.dll が見つかりません。")
        }
        "Managed by Proton / Wine prefix" => Some("Proton / Wine プレフィックスで管理"),
        "Managed by DXVK / Proton" => Some("DXVK / Proton で管理"),
        "dpnhpast.dll, dplayx.dll & dpnet.dll present in SysWOW64" => {
            Some("SysWOW64 に dpnhpast.dll・dplayx.dll・dpnet.dll を確認済み")
        }
        "Enable Legacy Components -> DirectPlay in Windows Features" => {
            Some("「Windows の機能」で「レガシー コンポーネント → DirectPlay」を有効にしてください")
        }
        "XInput 1.3 / D3DX9 runtime files present in SysWOW64" => {
            Some("SysWOW64 に XInput 1.3 / D3DX9 ランタイムを確認済み")
        }
        "Install Microsoft DirectX End-User Runtimes (June 2010)" => {
            Some("Microsoft DirectX エンドユーザー ランタイム (June 2010) を導入してください")
        }
        "vcruntime140.dll & msvcp140.dll present in SysWOW64" => {
            Some("SysWOW64 に vcruntime140.dll・msvcp140.dll を確認済み")
        }
        "Install Microsoft Visual C++ 2015–2022 Redistributable (x86)" => {
            Some("Microsoft Visual C++ 2015–2022 再頒布可能パッケージ (x86) を導入してください")
        }
        _ => None,
    };
    if let Some(ja) = exact {
        return ja.into();
    }
    if let Some(rest) = raw.strip_prefix("Verifying ") {
        if let Some(n) = rest.strip_suffix(" Retail FFXI & PlayOnline files in parallel") {
            return format!("公式 FFXI & プレイオンラインの {n} ファイルを並列検証中");
        }
        if let Some(counts) = rest.strip_prefix("Retail files (").and_then(|s| s.strip_suffix(')')) {
            return format!("公式ファイルを検証中 ({counts})");
        }
        if let Some(fname) = rest.strip_prefix("existing ").and_then(|s| s.strip_suffix('…')) {
            return format!("既存の {fname} を検証中…");
        }
    }
    if let Some(rest) = raw.strip_prefix("Scanning ")
        && let Some((prod, counts)) = rest.split_once(" files (")
        && let Some(counts) = counts.strip_suffix(')')
    {
        return format!("{prod} のファイルを走査中 ({counts})");
    }
    if let Some(rest) = raw.strip_prefix("Updating ")
        && let Some((prod, counts)) = rest.split_once(" (")
        && let Some(counts) = counts.strip_suffix(" files)")
    {
        return format!("{prod} を更新中 ({counts} ファイル)");
    }
    if let Some(prod) = raw.strip_prefix("Applying ").and_then(|s| s.strip_suffix(" updates…")) {
        return format!("{prod} の更新を適用中…");
    }
    if let Some(rest) = raw
        .strip_prefix("Cancelled after checking ")
        .and_then(|s| s.strip_suffix(" files"))
    {
        return format!("{rest} ファイルを確認した時点で中止しました");
    }
    if let Some(n) = raw
        .strip_prefix("All ")
        .and_then(|s| s.strip_suffix(" files verified clean — 0 missing, 0 mismatched"))
    {
        return format!("全 {n} ファイルの整合性を確認しました（不足 0 · 不一致 0）");
    }
    if let Some((ok, rest)) = raw.split_once(" ok · ")
        && let Some((miss, bad)) = rest.split_once(" missing · ")
        && let Some(bad) = bad.strip_suffix(" size mismatched")
    {
        return format!("正常 {ok} · 不足 {miss} · サイズ不一致 {bad}");
    }
    if let Some(vers) = raw.strip_prefix("Up to date (").and_then(|s| s.strip_suffix(')')) {
        return format!("最新バージョンです ({vers})");
    }
    if let Some(rest) = raw.strip_prefix("Updated ")
        && let Some((n, vers)) = rest.split_once(" file(s) · ")
    {
        return format!("{n} 個のファイルを更新しました · {vers}");
    }
    if let Some(rest) = raw.strip_prefix("Update failed: ") {
        return format!("アップデート失敗: {rest}");
    }
    if let Some(rest) = raw.strip_prefix("Verify failed: ") {
        return format!("ファイル確認失敗: {rest}");
    }
    if let Some(reg) = raw
        .strip_prefix("Checking official Square Enix ")
        .and_then(|s| s.strip_suffix(" installer manifest…"))
    {
        return format!("スクウェア・エニックス公式（{}）インストーラー情報を確認中…", t(reg));
    }
    if let Some(n) = raw
        .strip_prefix("All ")
        .and_then(|s| s.strip_suffix(" official installer files verified"))
    {
        return format!("公式インストーラー全 {n} ファイルを検証済み");
    }
    if let Some(n) = raw
        .strip_prefix("Downloaded all ")
        .and_then(|s| s.strip_suffix(" official installer files"))
    {
        return format!("公式インストーラー全 {n} ファイルのダウンロード完了");
    }
    if let Some(rest) = raw.strip_prefix("Downloading (")
        && let Some((counts, name)) = rest.split_once(" complete) — ")
    {
        return format!("ダウンロード中（{counts} 完了）— {name}");
    }
    if let Some(n) = raw
        .strip_prefix("Extracting official archive (")
        .and_then(|s| s.strip_suffix(" files)…"))
    {
        return format!("公式アーカイブを展開中（{n} ファイル）…");
    }
    if let Some(tool) = raw
        .strip_prefix("Unpacking archive via ")
        .and_then(|s| s.strip_suffix('…'))
    {
        return format!("{tool} でアーカイブを展開中…");
    }
    if let Some(menus) = raw
        .strip_prefix("All signatures matched (")
        .and_then(|s| s.strip_suffix("/7 login menus, D3D8 Eco, polcore.dll)."))
    {
        return format!("すべてのバイナリ署名が一致しました（自動ログイン {menus}/7・D3D8 省電力・polcore.dll）。");
    }
    if let Some(rest) = raw.strip_prefix("Needs attention: ")
        && let Some((items, menus)) = rest.rsplit_once(" (")
        && let Some(menus) = menus.strip_suffix(" menus).")
    {
        return format!("要確認: {items}（メニュー署名 {menus}）。");
    }
    raw.to_string()
}

pub fn translate_lsb_status(raw: &str) -> String {
    if !is_japanese() {
        return raw.to_string();
    }
    let exact = match raw {
        "Account profile not found." => Some("アカウント設定が見つかりません。"),
        "Select a LandSandBoat private server target first." => {
            Some("先に接続先をプライベートサーバーに設定してください。")
        }
        "Enter a private server host or IP first." => {
            Some("先にプライベートサーバーのホスト名またはIPを入力してください。")
        }
        "Enter a server username and password first." => {
            Some("サーバーのユーザー名とパスワードを入力してください。")
        }
        "Enter username, current password, and new password first." => {
            Some("ユーザー名、現在のパスワード、および新しいパスワードを入力してください。")
        }
        "Creating account on private server…" => Some("プライベートサーバー上にアカウントを作成中…"),
        "Updating password on private server…" => Some("プライベートサーバーのパスワードを更新中…"),
        "Account does not use a LandSandBoat server target." => {
            Some("このアカウントは LandSandBoat サーバー接続に設定されていません。")
        }
        "Server account created and credentials saved to vault." => {
            Some("サーバーアカウントを作成し、認証情報をボールトに保存しました。")
        }
        "Server account created and credentials saved to vault. Pinned server TLS certificate (TOFU)." => {
            Some("サーバーアカウントを作成して保存し、サーバーの TLS 証明書をピン留めしました (TOFU)。")
        }
        "Server password updated and saved to vault." => {
            Some("サーバーパスワードを更新し、ボールトに保存しました。")
        }
        "Server password updated and saved to vault. Pinned server TLS certificate (TOFU)." => {
            Some("サーバーパスワードを更新して保存し、サーバーの TLS 証明書をピン留めしました (TOFU)。")
        }
        _ => None,
    };
    if let Some(ja) = exact {
        return ja.into();
    }
    if let Some(host) = raw
        .strip_prefix("Reset pinned TLS certificate trust for ")
        .and_then(|s| s.strip_suffix('.'))
    {
        return format!("{host} のピン留めされた TLS 証明書信頼情報をリセットしました。");
    }
    if let Some(host) = raw
        .strip_prefix("No pinned TLS certificate was stored for ")
        .and_then(|s| s.strip_suffix('.'))
    {
        return format!("{host} に保存された TLS 証明書ピン留め情報はありませんでした。");
    }
    if let Some(err) = raw.strip_prefix("Failed to update known_servers.toml: ") {
        return format!("known_servers.toml の更新に失敗しました: {err}");
    }
    raw.to_string()
}

pub fn translate_social_error(raw: &str) -> String {
    if !is_japanese() {
        return raw.to_string();
    }
    match raw {
        "Selected account was not found." => "選択されたアカウントが見つかりません。".into(),
        "PlayOnline friends is only available for Retail PlayOnline accounts." => {
            "プレイオンライン フレンド機能は公式アカウントでのみ利用できます。".into()
        }
        "Configure a valid 8-character PlayOnline ID (e.g. ABCD1234) in the account editor." => {
            "アカウント編集画面で正しい8文字のプレイオンラインID（例: ABCD1234）を設定してください。".into()
        }
        "Save PlayOnline & Square Enix credentials in the account editor before signing in." => {
            "サインインする前にアカウント編集画面でプレイオンラインとスクウェア・エニックスの認証情報を保存してください。".into()
        }
        _ => raw.to_string(),
    }
}

pub fn translate_hook_manager_notice(raw: &str) -> String {
    if !is_japanese() {
        return raw.to_string();
    }
    let exact = match raw {
        "Synced official Windower 4 catalog." => Some("Windower 4 の公式カタログを同期しました。"),
        "Saved Windower default profile." => Some("Windower の既定プロファイルを保存しました。"),
        "Cannot disable LuaCore while Windower addons are enabled." => {
            Some("有効なアドオンがあるため LuaCore は無効化できません。")
        }
        "Cannot delete Windower's default profile." => {
            Some("Windower の既定プロファイルは削除できません。")
        }
        "Windower 4 folder was not found." => Some("Windower 4 のフォルダが見つかりません。"),
        "Ashita v4 folder was not found." => Some("Ashita v4 のフォルダが見つかりません。"),
        "Windower 4 does not use POL plugins." => Some("Windower 4 では POL プラグインは使用しません。"),
        "Another addon or plugin task is already running." => {
            Some("別のアドオン／プラグイン処理を実行中です。")
        }
        "Wait for Windower 4 update to finish first." => {
            Some("Windower 4 の更新完了をお待ちください。")
        }
        "Wait for Ashita v4 update to finish first." => {
            Some("Ashita v4 の更新完了をお待ちください。")
        }
        "Close running Final Fantasy XI sessions before removing a loaded DLL plugin." => {
            Some("DLL プラグインを削除する前に起動中の FFXI を終了してください。")
        }
        "Close running Final Fantasy XI sessions before installing a DLL plugin." => {
            Some("DLL プラグインを導入する前に起動中の FFXI を終了してください。")
        }
        "Close running Final Fantasy XI sessions before updating a DLL plugin." => {
            Some("DLL プラグインを更新する前に起動中の FFXI を終了してください。")
        }
        "All GitHub addons are up to date." => Some("GitHub アドオンはすべて最新です。"),
        "No GitHub addons installed yet." => Some("GitHub から導入されたアドオンはまだありません。"),
        "No GitHub addon updates ready to apply." => Some("適用できる GitHub アドオンの更新はありません。"),
        "This addon is not tracked from GitHub." => Some("このアドオンは GitHub 追跡対象ではありません。"),
        "Invalid Ashita boot config filename." => Some("無効な Ashita ブート設定ファイル名です。"),
        "Invalid Windower profile name." => Some("無効な Windower プロファイル名です。"),
        "Invalid Windower console key." => Some("無効なコンソールキーです。"),
        "Invalid Windower item name." | "Invalid Ashita item name." => Some("無効な項目名です。"),
        "Data folder was not found." => Some("データフォルダが見つかりません。"),
        _ => None,
    };
    if let Some(ja) = exact {
        return ja.into();
    }
    if let Some(rest) = raw.strip_prefix("Catalog sync failed: ") {
        return format!("カタログ同期に失敗しました: {rest}");
    }
    if let Some(name) = raw
        .strip_prefix("Installed and enabled Plugin '")
        .and_then(|s| s.strip_suffix("'."))
    {
        return format!("プラグイン「{name}」を導入して有効化しました。");
    }
    if let Some(name) = raw
        .strip_prefix("Installed and enabled Addon '")
        .and_then(|s| s.strip_suffix("'."))
    {
        return format!("アドオン「{name}」を導入して有効化しました。");
    }
    if let Some(rest) = raw.strip_prefix("Install '")
        && let Some((name, err)) = rest.split_once("' failed: ")
    {
        return format!("「{name}」の導入に失敗しました: {err}");
    }
    if let Some(name) = raw.strip_prefix("Enabled '").and_then(|s| s.strip_suffix("'.")) {
        return format!("「{name}」を有効化しました。");
    }
    if let Some(name) = raw.strip_prefix("Disabled '").and_then(|s| s.strip_suffix("'.")) {
        return format!("「{name}」を無効化しました。");
    }
    if let Some(name) = raw.strip_prefix("Uninstalled '").and_then(|s| s.strip_suffix("'.")) {
        return format!("「{name}」を削除しました。");
    }
    if let Some(name) = raw
        .strip_prefix("Saved Windower profile '")
        .and_then(|s| s.strip_suffix("'."))
    {
        return format!("Windower プロファイル「{name}」を保存しました。");
    }
    if let Some(name) = raw
        .strip_prefix("Deleted Windower profile '")
        .and_then(|s| s.strip_suffix("'."))
    {
        return format!("Windower プロファイル「{name}」を削除しました。");
    }
    if let Some(rest) = raw.strip_prefix("Installed '")
        && let Some((name, slug)) = rest.split_once("' from ")
        && let Some(slug) = slug.strip_suffix('.')
    {
        return format!("{slug} から「{name}」を導入しました。");
    }
    if let Some(rest) = raw.strip_prefix("Updated '")
        && let Some((name, slug)) = rest.split_once("' from ")
        && let Some(slug) = slug.strip_suffix('.')
    {
        return format!("{slug} から「{name}」を更新しました。");
    }
    if let Some(name) = raw
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix("' is already up to date."))
    {
        return format!("「{name}」は既に最新です。");
    }
    if let Some(n) = raw
        .strip_prefix("Found ")
        .and_then(|s| s.strip_suffix(" GitHub addon update(s)."))
    {
        return format!("GitHub アドオンの更新が {n} 件見つかりました。");
    }
    if let Some(n) = raw
        .strip_prefix("Updated ")
        .and_then(|s| s.strip_suffix(" GitHub addon(s)."))
    {
        return format!("{n} 件の GitHub アドオンを更新しました。");
    }
    raw.to_string()
}
