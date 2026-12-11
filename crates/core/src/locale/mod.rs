//! Zero-crate launcher UI localization (`System` / `English` / `Japanese`).
//!
//! - English fast-path: single `Acquire` atomic load returning the borrowed `&'static str` key.
//! - Japanese path: O(1) `OnceLock<HashMap<&'static str, &'static str>>` built once from modular
//!   domain tables (`common`, `pages`, `sheet`, `features`, `settings`), paired with SOV-aware
//!   parameterized formatters (`fmt`) and snapshot-boundary dynamic translators (`status`).

mod common;
mod features;
mod format;
mod format_ext;
pub mod fmt {
    pub use super::format::*;
    pub use super::format_ext::*;
}
mod pages;
mod settings;
mod sheet;
#[path = "core_status.rs"]
pub mod status;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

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
static JA_TABLE: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();

#[cfg(test)]
thread_local! {
    static TEST_JAPANESE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

const ALL_TABLES: &[(&str, &[(&str, &str)])] = &[
    ("common", common::ENTRIES),
    ("pages", pages::ENTRIES),
    ("sheet", sheet::ENTRIES),
    ("features", features::ENTRIES),
    ("settings", settings::ENTRIES),
];

impl UiLanguage {
    /// Resolve whether this language selection should display Japanese UI right now.
    pub fn resolve_is_japanese(self) -> bool {
        match self {
            Self::Japanese => true,
            Self::English => false,
            Self::System => detect_os_is_japanese(),
        }
    }

    /// Activate this language selection globally without requiring a launcher restart.
    pub fn activate(self) {
        let ja = self.resolve_is_japanese();
        #[cfg(test)]
        {
            // Isolate per-thread language switches during parallel `cargo test` execution
            // and keep `UiLanguage::System` deterministic across developer OS locales.
            let test_ja = match self {
                Self::Japanese => true,
                Self::English | Self::System => {
                    let _ = ja;
                    false
                }
            };
            TEST_JAPANESE.with(|c| c.set(Some(test_ja)));
        }
        #[cfg(not(test))]
        {
            JAPANESE.store(ja, Ordering::Release);
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::System => phrase("System", "システム"),
            Self::English => "English",
            Self::Japanese => "日本語",
        }
    }
}

#[inline]
pub fn is_japanese() -> bool {
    #[cfg(test)]
    if let Some(ja) = TEST_JAPANESE.with(std::cell::Cell::get) {
        return ja;
    }
    JAPANESE.load(Ordering::Acquire)
}

#[inline]
pub fn phrase(en: &'static str, ja: &'static str) -> &'static str {
    if is_japanese() { ja } else { en }
}

pub fn t(english: &str) -> &str {
    if !is_japanese() {
        return english;
    }
    let map = JA_TABLE.get_or_init(build_ja_map);
    map.get(english).copied().unwrap_or(english)
}

fn build_ja_map() -> HashMap<&'static str, &'static str> {
    let cap: usize = ALL_TABLES.iter().map(|(_, t)| t.len()).sum();
    let mut map = HashMap::with_capacity(cap);
    for &(_, entries) in ALL_TABLES {
        for &(en, ja) in entries {
            map.insert(en, ja);
        }
    }
    map
}

fn detect_os_is_japanese() -> bool {
    #[cfg(windows)]
    {
        crate::util::win32::detect_windows_is_japanese()
    }
    #[cfg(not(windows))]
    {
        detect_posix_is_japanese_with(|k| std::env::var(k).ok())
    }
}

#[cfg(any(not(windows), test))]
pub(crate) fn detect_posix_is_japanese_with(
    mut get_var: impl FnMut(&str) -> Option<String>,
) -> bool {
    let posix_winner = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .find_map(|k| get_var(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()));
    if let Some(ref winner) = posix_winner {
        if winner.eq_ignore_ascii_case("C")
            || winner.eq_ignore_ascii_case("POSIX")
            || winner
                .split_once('.')
                .is_some_and(|(base, _)| base.eq_ignore_ascii_case("C") || base.eq_ignore_ascii_case("POSIX"))
        {
            return false;
        }
        if is_japanese_locale_tag(winner) {
            return true;
        }
    }
    if let Some(language) = get_var("LANGUAGE") {
        return is_japanese_locale_tag(&language);
    }
    false
}

/// Boundary-safe BCP-47 / POSIX locale tag matcher (`ja`, `ja_JP.UTF-8`, `ja-JP`, `ja:en`, `jp`, `jpn`).
/// Inspects only the primary entry in colon-separated `LANGUAGE` lists so `en_US:ja` stays English.
pub(crate) fn is_japanese_locale_tag(raw: &str) -> bool {
    let Some(first) = raw.split(':').map(str::trim).find(|s| !s.is_empty()) else {
        return false;
    };
    let primary = first
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or("")
        .trim();
    primary.eq_ignore_ascii_case("ja")
        || primary.eq_ignore_ascii_case("jp")
        || primary.eq_ignore_ascii_case("jpn")
}

#[cfg(test)]
pub(crate) fn with_test_japanese<R>(ja: bool, f: impl FnOnce() -> R) -> R {
    struct Guard(Option<bool>);
    impl Drop for Guard {
        fn drop(&mut self) {
            TEST_JAPANESE.with(|c| c.set(self.0));
        }
    }
    let prev = TEST_JAPANESE.with(|c| {
        let old = c.get();
        c.set(Some(ja));
        old
    });
    let _guard = Guard(prev);
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROPER_NOUN_ALLOWLIST: &[&str] = &[
        "0-GPU",
        "Ashita GitHub ↗",
        "BG Wiki",
        "DXVK",
        "DirectPlay",
        "FFXIAH",
        "KraturLabs/XIris ↗",
        "ReShade",
        "ReShade.me ↗",
        "Sony DualSense",
        "Steam Deck",
        "Windower.net ↗",
        "Wine / Proton · DXVK",
        "Xbox / XInput",
        "Xbox Series X",
        "dgVoodoo2",
    ];

    #[test]
    fn language_activation_switches_cleanly_between_en_and_ja() {
        with_test_japanese(false, || {
            UiLanguage::Japanese.activate();
            assert!(is_japanese());
            assert_eq!(t("Settings"), "設定");
            assert_eq!(t("Untranslated literal"), "Untranslated literal");
            assert_eq!(fmt::play_count(3), "プレイ (3)");
            assert_eq!(fmt::mapped_button("Confirm", "A"), "「決定」を A に割り当てました");
            assert_eq!(status::translate_status_text("Next OTP in 12s"), "12秒後に次のOTP");
            assert_eq!(status::translate_status_text("Shutting down…"), "終了中…");
            assert_eq!(
                status::translate_job_step("Verifying Retail files (50 / 100)"),
                "公式ファイルを検証中 (50 / 100)"
            );
            assert_eq!(status::translate_backup_kind("Before update"), "更新前自動");
            assert_eq!(
                status::translate_lsb_status("Creating account on private server…"),
                "プライベートサーバー上にアカウントを作成中…"
            );
            assert_eq!(t("Addons & Plugins"), "アドオン・プラグイン");
            assert_eq!(
                fmt::hook_counts_summary(3, 5, 12),
                "有効 3 · 導入済 5 · 全 12件"
            );
            assert_eq!(
                status::translate_hook_manager_notice("Installed and enabled Addon 'GearSwap'."),
                "アドオン「GearSwap」を導入して有効化しました。"
            );

            UiLanguage::English.activate();
            assert!(!is_japanese());
            assert_eq!(t("Settings"), "Settings");
            assert_eq!(fmt::play_count(3), "Play 3");
            assert_eq!(fmt::mapped_button("Confirm", "A"), "Mapped Confirm → A");
            assert_eq!(status::translate_status_text("Next OTP in 12s"), "Next OTP in 12s");
            assert_eq!(status::translate_status_text("Shutting down…"), "Shutting down…");
        });
    }

    #[test]
    fn no_duplicate_keys_across_tables() {
        let mut seen: HashMap<&'static str, &'static str> = HashMap::new();
        for &(table_name, entries) in ALL_TABLES {
            for &(en, _) in entries {
                if let Some(prev_table) = seen.insert(en, table_name) {
                    panic!("duplicate i18n key {en:?} in {table_name} (already in {prev_table})");
                }
            }
        }
    }

    #[test]
    fn no_empty_or_whitespace_translations() {
        for &(table_name, entries) in ALL_TABLES {
            assert!(!entries.is_empty(), "table {table_name} must not be empty");
            for &(en, ja) in entries {
                assert!(!en.trim().is_empty(), "empty English key in {table_name}");
                assert!(!ja.trim().is_empty(), "empty Japanese translation for {en:?} in {table_name}");
                assert_eq!(en, en.trim(), "untrimmed English key {en:?} in {table_name}");
                assert_eq!(ja, ja.trim(), "untrimmed Japanese value for {en:?} in {table_name}");
            }
        }
    }

    #[test]
    fn no_accidental_untranslated_entries() {
        for &(table_name, entries) in ALL_TABLES {
            for &(en, ja) in entries {
                if en == ja {
                    assert!(
                        PROPER_NOUN_ALLOWLIST.contains(&en),
                        "untranslated entry {en:?} in {table_name} is not in PROPER_NOUN_ALLOWLIST"
                    );
                }
            }
        }
    }

    #[test]
    fn locale_tag_parser_matrix() {
        for tag in [
            "ja",
            "JA",
            "ja_JP",
            "ja_JP.UTF-8",
            "ja_JP.eucJP",
            "ja-JP",
            "ja-Hira-JP",
            "ja@euro",
            "jp",
            "JP",
            "jpn",
            "JPN",
            "ja:en_US:en",
            "  ja_JP.UTF-8  ",
        ] {
            assert!(is_japanese_locale_tag(tag), "expected {tag:?} to match Japanese");
        }
        for tag in [
            "",
            "   ",
            "C",
            "C.UTF-8",
            "POSIX",
            "en",
            "en_US.UTF-8",
            "en-JP",
            "en_JP.UTF-8",
            "en_US:ja_JP",
            "zh_CN.UTF-8",
            "ko_KR.UTF-8",
            "java",
            "japan",
            "jpx",
        ] {
            assert!(!is_japanese_locale_tag(tag), "expected {tag:?} NOT to match Japanese");
        }

        // Strict POSIX precedence: LC_ALL > LC_MESSAGES > LANG, with C/POSIX suppressing LANGUAGE.
        assert!(!detect_posix_is_japanese_with(|k| match k {
            "LC_ALL" => Some("en_US.UTF-8".into()),
            "LC_MESSAGES" | "LANG" => Some("ja_JP.UTF-8".into()),
            _ => None,
        }));
        assert!(detect_posix_is_japanese_with(|k| match k {
            "LC_ALL" => Some(String::new()),
            "LC_MESSAGES" => Some("ja_JP.UTF-8".into()),
            "LANG" => Some("en_US.UTF-8".into()),
            _ => None,
        }));
        assert!(detect_posix_is_japanese_with(|k| match k {
            "LANG" => Some("ja_JP.UTF-8".into()),
            _ => None,
        }));
        assert!(!detect_posix_is_japanese_with(|k| match k {
            "LC_ALL" => Some("C".into()),
            "LANGUAGE" => Some("ja:en".into()),
            _ => None,
        }));
        assert!(!detect_posix_is_japanese_with(|k| match k {
            "LANG" => Some("POSIX".into()),
            "LANGUAGE" => Some("ja:en".into()),
            _ => None,
        }));
        assert!(detect_posix_is_japanese_with(|k| match k {
            "LANG" => Some("en_US.UTF-8".into()),
            "LANGUAGE" => Some("ja:en".into()),
            _ => None,
        }));
        assert!(!detect_posix_is_japanese_with(|k| match k {
            "LANG" => Some("en_US.UTF-8".into()),
            "LANGUAGE" => Some("en_US:ja".into()),
            _ => None,
        }));
    }
}
