//! Launcher UI localization (`System` / `English` / `Japanese`).

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UiLanguage {
    #[default]
    #[serde(rename = "system")]
    System,
    #[serde(rename = "en")]
    English,
    #[serde(rename = "ja")]
    Japanese,
}

static JAPANESE: AtomicBool = AtomicBool::new(false);

impl UiLanguage {
    pub fn activate(self) {
        // Keep `System` on English while Japanese localization is `(Beta)` so Japanese OS users
        // are not shown a partially translated chrome unless they explicitly pick `Japanese`.
        let ja = matches!(self, Self::Japanese);
        JAPANESE.store(ja, Ordering::Relaxed);
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::English => "English",
            Self::Japanese => "日本語",
        }
    }
}

pub fn is_japanese() -> bool {
    JAPANESE.load(Ordering::Relaxed)
}

pub fn phrase(en: &'static str, ja: &'static str) -> &'static str {
    if is_japanese() {
        ja
    } else {
        en
    }
}

pub fn t(english: &'static str) -> &'static str {
    if !is_japanese() {
        return english;
    }
    match english {
        "Home" => "ホーム",
        "Friends" => "フレンド",
        "Downloads" => "ダウンロード",
        "Features" => "機能",
        "Logs" => "ログ",
        "Settings" => "設定",
        "Accounts" => "アカウント",
        "+ Add account" => "＋ アカウントを追加",
        "Add account" => "アカウントを追加",
        "Play" => "プレイ",
        "Ready" => "準備完了",
        "Ready to play" => "プレイ準備完了",
        "In game" => "プレイ中",
        "Signed in" => "サインイン済み",
        "Working" => "処理中",
        "Shut down" => "終了",
        "Summon" => "表示",
        "General" => "一般",
        "Graphics" => "グラフィック",
        "Sound & interface" => "サウンドとUI",
        "System" => "システム",
        "Layout" => "レイアウト",
        "Hotkeys" => "ホットキー",
        "Clients" => "クライアント",
        "Backups" => "バックアップ",
        "Not installed" => "未インストール",
        "Up to date" => "最新",
        "Update now" => "今すぐ更新",
        "Check updates" => "更新を確認",
        "Scan again" => "再スキャン",
        "Repair files" => "ファイルを修復",
        "Undo layout" => "レイアウトを戻す",
        "Start with Windows" => "Windows 起動時に開始",
        "Close to tray" => "閉じるボタンでトレイに最小化",
        "Companion programs" => "連携プログラム",
        "Language" => "言語",
        _ => english,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_activation_switches_cleanly_between_en_and_ja() {
        UiLanguage::Japanese.activate();
        assert!(is_japanese());
        assert_eq!(t("Settings"), "設定");
        assert_eq!(t("Untranslated literal"), "Untranslated literal");
        // `System` stays on English while Japanese is `(Beta)`.
        UiLanguage::System.activate();
        assert!(!is_japanese());
        assert_eq!(t("Settings"), "Settings");
        UiLanguage::English.activate();
        assert!(!is_japanese());
        assert_eq!(t("Settings"), "Settings");
    }
}
