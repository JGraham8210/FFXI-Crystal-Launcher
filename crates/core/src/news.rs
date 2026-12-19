//! Live PlayOnline News RSS fetcher (unified hardened HTTPS transport via `http.rs`).
//!
//! Fetches Square Enix's official English (`ff11us/polnews/news.xml`) or Japanese
//! (`ff11/polnews/news.xml` + `pcd/topics/ff11/topics.xml`) feeds with an instant offline fallback.

use crate::http::{
    fetch_https, host_matches_any, parse_https_host, strip_html_tags, validate_redirect_location,
    RequestOpts,
};
use crate::locale::{is_japanese, phrase};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewsKind {
    Update,
    Event,
    Maintenance,
    Topic,
}

impl NewsKind {
    pub fn label(self) -> &'static str {
        if is_japanese() {
            match self {
                Self::Update => "アップデート",
                Self::Event => "キャンペーン",
                Self::Maintenance => "メンテナンス",
                Self::Topic => "トピックス",
            }
        } else {
            match self {
                Self::Update => "VERSION UPDATE",
                Self::Event => "CAMPAIGN",
                Self::Maintenance => "MAINTENANCE",
                Self::Topic => "PLAYONLINE",
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewsItem {
    pub kind: NewsKind,
    pub date: String,
    pub title: String,
    pub teaser: String,
    pub url: String,
}

const DEFAULT_POL_NEWS_URL_EN: &str = "https://www.playonline.com/ff11us/index.shtml";
const DEFAULT_POL_NEWS_URL_JA: &str = "https://www.playonline.com/ff11/index.shtml";
const EN_NEWS_FEED_URL: &str = "https://www.playonline.com/ff11us/polnews/news.xml";
const JA_NEWS_FEED_URL: &str = "https://www.playonline.com/ff11/polnews/news.xml";
const JA_TOPICS_FEED_URL: &str = "https://www.playonline.com/pcd/topics/ff11/topics.xml";
const MAX_NEWS_FEED_BYTES: u64 = 512 * 1024;
const ALLOWED_NEWS_DOMAINS: &[&str] = &[
    "playonline.com",
    "square-enix.com",
    "square-enix-games.com",
];

/// Returns the active official PlayOnline FFXI news homepage URL for the current UI language.
pub fn default_pol_news_url() -> &'static str {
    phrase(DEFAULT_POL_NEWS_URL_EN, DEFAULT_POL_NEWS_URL_JA)
}

const fn fallback_url_for(ja: bool) -> &'static str {
    if ja {
        DEFAULT_POL_NEWS_URL_JA
    } else {
        DEFAULT_POL_NEWS_URL_EN
    }
}

/// Fallback headlines shown immediately before live fetch completes (or offline).
pub fn fallback_news() -> Vec<NewsItem> {
    if is_japanese() {
        vec![
            NewsItem {
                kind: NewsKind::Update,
                date: "最新".into(),
                title: "ファイナルファンタジーXI バージョンアップ情報".into(),
                teaser: "アンバスケードの更新、ジョブ調整、および今月のキャンペーン日程のお知らせ。".into(),
                url: DEFAULT_POL_NEWS_URL_JA.into(),
            },
            NewsItem {
                kind: NewsKind::Event,
                date: "キャンペーン".into(),
                title: "フェイス＆チェーン経験値ステップアップキャンペーン".into(),
                teaser: "エグゼンプラーポイントボーナス、印章ドロップ率アップ、ユニティ：ウォンテッド特別企画を開催中。".into(),
                url: DEFAULT_POL_NEWS_URL_JA.into(),
            },
            NewsItem {
                kind: NewsKind::Topic,
                date: "Crystal Launcher".into(),
                title: "プレイオンライン & FFXI ランチャー".into(),
                teaser: "複数アカウントの同時起動、Windower / Ashita アドオン管理、FFXI アップデートに対応しています。".into(),
                url: DEFAULT_POL_NEWS_URL_JA.into(),
            },
        ]
    } else {
        vec![
            NewsItem {
                kind: NewsKind::Update,
                date: "Latest".into(),
                title: "FINAL FANTASY XI Version Update Details".into(),
                teaser: "Ambuscade rotation refresh, job adjustments, and monthly campaign schedule.".into(),
                url: DEFAULT_POL_NEWS_URL_EN.into(),
            },
            NewsItem {
                kind: NewsKind::Event,
                date: "Campaign".into(),
                title: "Alter Ego & Chain Experience Campaign".into(),
                teaser: "Bonus exemplar points, double seals, and special Unity Wanted dial campaigns.".into(),
                url: DEFAULT_POL_NEWS_URL_EN.into(),
            },
            NewsItem {
                kind: NewsKind::Topic,
                date: "Crystal Launcher".into(),
                title: "PlayOnline & FFXI Launcher".into(),
                teaser: "Launch multiple accounts, manage Windower and Ashita addons, and keep FFXI up to date.".into(),
                url: DEFAULT_POL_NEWS_URL_EN.into(),
            },
        ]
    }
}

/// Fetch live Square Enix PlayOnline RSS news strictly over HTTPS (never downgrading to port 80).
pub(crate) fn fetch_live_pol_news_for(ja: bool) -> Result<Vec<NewsItem>, String> {
    if !ja {
        return fetch_single_feed(EN_NEWS_FEED_URL, false);
    }
    let (pol_res, topics_res) = std::thread::scope(|s| {
        let h_news = s.spawn(|| fetch_single_feed(JA_NEWS_FEED_URL, true));
        let h_topics = s.spawn(|| fetch_single_feed(JA_TOPICS_FEED_URL, true));
        (
            h_news
                .join()
                .unwrap_or_else(|_| Err("JP news feed worker panicked".into())),
            h_topics
                .join()
                .unwrap_or_else(|_| Err("JP topics feed worker panicked".into())),
        )
    });
    match (pol_res, topics_res) {
        (Ok(news), Ok(topics)) => Ok(merge_and_dedup_news(news, topics, 12)),
        (Ok(items), Err(_)) | (Err(_), Ok(items)) => Ok(items),
        (Err(e1), Err(e2)) => Err(format!("{e1}; {e2}")),
    }
}

fn fetch_single_feed(url: &str, ja: bool) -> Result<Vec<NewsItem>, String> {
    let opts = RequestOpts {
        headers: &["User-Agent: CrystalLauncher/1.3"],
        cookie: None,
        connect_timeout_secs: 6,
        max_time_secs: 8,
        max_redirs: 3,
        max_bytes: MAX_NEWS_FEED_BYTES,
        http2: false,
        head_only: false,
    };
    let check_redir = |loc: &str| {
        validate_redirect_location(loc, is_allowed_pol_news_https_url, |p| {
            p.starts_with('/') && !p.starts_with("//")
        })
    };
    let resp = fetch_https(url, &opts, Some(&check_redir), Some(&is_allowed_pol_news_https_url))
        .map_err(|e| e.to_string())?;
    let xml = String::from_utf8_lossy(&resp.body);
    let items = parse_rss_items_for(&xml, ja);
    if items.is_empty() {
        return Err("no <item> entries found in PlayOnline feed".into());
    }
    Ok(items)
}

/// Interleave and deduplicate items from PlayOnline Information (`news.xml`) and Topics (`topics.xml`).
pub fn merge_and_dedup_news(
    primary: Vec<NewsItem>,
    secondary: Vec<NewsItem>,
    limit: usize,
) -> Vec<NewsItem> {
    let mut out: Vec<NewsItem> = Vec::with_capacity(limit);
    let mut it_a = primary.into_iter();
    let mut it_b = secondary.into_iter();
    let push_unique = |out: &mut Vec<NewsItem>, item: NewsItem| {
        if out.len() >= limit {
            return;
        }
        let is_fallback_url =
            item.url == DEFAULT_POL_NEWS_URL_JA || item.url == DEFAULT_POL_NEWS_URL_EN;
        let dup = out.iter().any(|existing| {
            existing.title == item.title || (!is_fallback_url && existing.url == item.url)
        });
        if !dup {
            out.push(item);
        }
    };
    loop {
        match (it_a.next(), it_b.next()) {
            (None, None) => break,
            (Some(a), Some(b)) => {
                push_unique(&mut out, a);
                push_unique(&mut out, b);
            }
            (Some(a), None) => push_unique(&mut out, a),
            (None, Some(b)) => push_unique(&mut out, b),
        }
        if out.len() >= limit {
            break;
        }
    }
    out
}

/// RSS 1.0 (RDF) + RSS 2.0 `<item>` parser for PlayOnline's `news.xml` and `topics.xml`.
pub(crate) fn parse_rss_items_for(xml: &str, ja: bool) -> Vec<NewsItem> {
    let mut out = Vec::new();
    let mut rest = xml;
    let default_date = if ja { "最新" } else { "Latest" };
    let default_teaser = if ja {
        "詳細はプレイオンライン公式のお知らせをご確認ください。"
    } else {
        "Read the full PlayOnline announcement for details."
    };
    while let Some(start) = rest.find("<item") {
        let after_tag = &rest[start + 5..];
        let next_ch = after_tag.chars().next();
        if !matches!(next_ch, Some('>' | ' ' | '\t' | '\r' | '\n')) {
            rest = after_tag;
            continue;
        }
        let Some(gt) = after_tag.find('>') else {
            break;
        };
        let after_start = &after_tag[gt + 1..];
        let Some(end) = after_start.find("</item>") else {
            break;
        };
        let block = &after_start[..end];
        rest = &after_start[end + 7..];

        let raw_title = extract_tag(block, "title").unwrap_or_default();
        let title = sanitize_rss_text(&decode_xml_entities(&raw_title));
        if title.is_empty() {
            continue;
        }
        let raw_link = extract_tag(block, "link").unwrap_or_default();
        let url = sanitize_news_url_for(&decode_xml_entities(&raw_link), ja);
        let raw_date = extract_tag(block, "pubDate")
            .or_else(|| extract_tag(block, "dc:date"))
            .unwrap_or_default();
        let date = sanitize_rss_text(&shorten_pub_date_for(&decode_xml_entities(&raw_date), ja));
        let desc = extract_tag(block, "description").unwrap_or_default();
        let teaser_max = if ja { 84 } else { 130 };
        let teaser = sanitize_rss_text(&strip_html_and_trim_for(&decode_xml_entities(&desc), teaser_max, ja));
        let kind = classify_news(&title);

        out.push(NewsItem {
            kind,
            date: if date.is_empty() { default_date.into() } else { date },
            title,
            teaser: if teaser.is_empty() { default_teaser.into() } else { teaser },
            url,
        });
        if out.len() >= 12 {
            break;
        }
    }
    out
}

fn extract_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = block.find(&open)? + open.len();
    let tail = &block[s..];
    let e = tail.find(&close)?;
    let raw = tail[..e].trim();
    let un_cdata = raw
        .strip_prefix("<![CDATA[")
        .and_then(|x| x.strip_suffix("]]>"))
        .unwrap_or(raw);
    Some(un_cdata.trim().to_string())
}

fn classify_news(title: &str) -> NewsKind {
    let lower = title.to_ascii_lowercase();
    if lower.contains("maintenance")
        || lower.contains("recovery")
        || lower.contains("issue")
        || title.contains("メンテナンス")
        || title.contains("障害")
        || title.contains("復旧")
    {
        NewsKind::Maintenance
    } else if lower.contains("version update")
        || lower.contains("updated")
        || title.contains("バージョンアップ")
        || title.contains("更新")
    {
        NewsKind::Update
    } else if lower.contains("campaign")
        || lower.contains("event")
        || lower.contains("bout")
        || lower.contains("login")
        || title.contains("キャンペーン")
        || title.contains("イベント")
        || title.contains("ログイン")
    {
        NewsKind::Event
    } else {
        NewsKind::Topic
    }
}

#[cfg(test)]
fn shorten_pub_date(raw: &str) -> String {
    shorten_pub_date_for(raw, is_japanese())
}

fn shorten_pub_date_for(raw: &str, ja: bool) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parse_two_ascii_digits = |hi: u8, lo: u8| -> Option<u32> {
        if hi.is_ascii_digit() && lo.is_ascii_digit() {
            Some(u32::from(hi - b'0') * 10 + u32::from(lo - b'0'))
        } else {
            None
        }
    };
    let bytes = raw.as_bytes();
    if bytes.len() >= 10
        && (bytes[4] == b'-' || bytes[4] == b'/')
        && (bytes[7] == b'-' || bytes[7] == b'/')
        && let (Some(m), Some(d)) = (
            parse_two_ascii_digits(bytes[5], bytes[6]),
            parse_two_ascii_digits(bytes[8], bytes[9]),
        )
        && (1..=12).contains(&m)
        && (1..=31).contains(&d)
    {
        return if ja {
            format!("{m}月{d}日")
        } else {
            format!("{} {d}", MONTHS[(m - 1) as usize])
        };
    }
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() >= 4 {
        if ja
            && let Ok(d) = parts[1].parse::<u32>()
            && let Some(m_idx) = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(parts[2]))
        {
            return format!("{}月{d}日", m_idx + 1);
        }
        format!("{} {}", parts[2], parts[1])
    } else if raw.is_empty() {
        if ja { "最新".into() } else { "Latest".into() }
    } else {
        raw.chars().take(12).collect()
    }
}

fn strip_html_and_trim_for(raw: &str, max_chars: usize, ja: bool) -> String {
    let spaced = raw
        .replace("<br />", " ")
        .replace("<br/>", " ")
        .replace("<br>", " ")
        .replace("<BR>", " ")
        .replace("<BR />", " ");
    let stripped = strip_html_tags(&spaced, true, Some(max_chars.saturating_add(1)));
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        if ja {
            "詳細はプレイオンライン公式のお知らせをご確認ください。".into()
        } else {
            "Read the full PlayOnline announcement for details.".into()
        }
    } else if trimmed.chars().count() > max_chars {
        let cut: String = trimmed.chars().take(max_chars).collect();
        let clean = cut.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '「' | '（' | '('));
        format!("{clean}…")
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn decode_xml_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';')
            && semi <= 12
        {
            let ent = &after[..semi];
            let decoded = match ent {
                "amp" => Some('&'),
                "quot" => Some('"'),
                "#39" | "apos" => Some('\''),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "nbsp" => Some(' '),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn is_forbidden_bidi_or_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{FEFF}'
    ) || ch.is_control()
}

/// Strip Unicode BiDi override/isolate marks (`U+202A..=U+202E`, `U+2066..=U+2069`, etc.) and
/// control characters while collapsing runs of whitespace.
pub fn sanitize_rss_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\t' | '\n' | '\r' | ' ') {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else if !is_forbidden_bidi_or_control(ch) {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn is_allowed_pol_news_https_url(url: &str) -> bool {
    parse_https_host(url).is_some_and(|h| host_matches_any(&h, ALLOWED_NEWS_DOMAINS))
}

fn sanitize_news_url_for(raw: &str, ja: bool) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&ch| !is_forbidden_bidi_or_control(ch) && !ch.is_whitespace())
        .collect();
    let candidate = if let Some(rest) = cleaned.strip_prefix("http://") {
        format!("https://{rest}")
    } else {
        cleaned
    };
    if is_allowed_pol_news_https_url(&candidate) {
        candidate
    } else {
        fallback_url_for(ja).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locale::with_test_japanese;

    #[test]
    fn parses_playonline_rss_xml_cleanly() {
        with_test_japanese(false, || {
            let xml = r#"
            <rss><channel>
              <item>
                <title>November Version Update Details &amp; Notes</title>
                <link>http://www.playonline.com/ff11us/polnews/news28000.shtml</link>
                <pubDate>Tue, 18 Nov 2026 08:00:00 GMT</pubDate>
                <description><![CDATA[<p>New Ambuscade foes and balance adjustments.</p>]]></description>
              </item>
              <item>
                <title>Emergency Server Maintenance</title>
                <link>http://www.playonline.com/ff11us/polnews/news28001.shtml</link>
                <pubDate>Wed, 19 Nov 2026 04:00:00 GMT</pubDate>
                <description>All Worlds maintenance notice.</description>
              </item>
            </channel></rss>
            "#;

            let items = parse_rss_items_for(xml, false);
            assert_eq!(items.len(), 2);
            assert_eq!(items[0].kind, NewsKind::Update);
            assert_eq!(items[0].date, "Nov 18");
            assert_eq!(items[0].title, "November Version Update Details & Notes");
            assert!(items[0].teaser.contains("New Ambuscade foes"));
            assert_eq!(items[1].kind, NewsKind::Maintenance);

            let rdf = r#"
            <rdf:RDF>
              <channel><items><rdf:Seq><rdf:li resource="x" /></rdf:Seq></items></channel>
              <item rdf:about="http://www.playonline.com/ff11us/polnews/news27827.shtml">
                <title>FINAL FANTASY XI Updated (Nov. 18)</title>
                <link>http://www.playonline.com/ff11us/polnews/news27827.shtml</link>
                <description><![CDATA[A FINAL FANTASY XI version update was performed.<br><br>Details inside.]]></description>
                <dc:date>2026-11-18T08:00:00Z</dc:date>
              </item>
            </rdf:RDF>
            "#;
            let rdf_items = parse_rss_items_for(rdf, false);
            assert_eq!(rdf_items.len(), 1);
            assert_eq!(rdf_items[0].date, "Nov 18");
            assert_eq!(rdf_items[0].kind, NewsKind::Update);
            assert_eq!(
                rdf_items[0].url,
                "https://www.playonline.com/ff11us/polnews/news27827.shtml"
            );
        });
    }

    #[test]
    fn parses_japanese_rdf_feeds_classifies_keywords_and_formats_dates() {
        with_test_japanese(true, || {
            assert_eq!(NewsKind::Update.label(), "アップデート");
            assert_eq!(NewsKind::Event.label(), "キャンペーン");
            assert_eq!(NewsKind::Maintenance.label(), "メンテナンス");
            assert_eq!(NewsKind::Topic.label(), "トピックス");
            assert_eq!(shorten_pub_date("2026-12-11T17:00:00+09:00"), "12月11日");
            assert_eq!(shorten_pub_date("Fri, 04 Dec 2026 08:00:00 GMT"), "12月4日");
            assert_eq!(shorten_pub_date(""), "最新");

            let jp_news_rdf = r#"
            <rdf:RDF>
              <item rdf:about="http://www.playonline.com/ff11/polnews/news28100.shtml">
                <title>全ワールド メンテナンス作業のお知らせ(12/11)</title>
                <link>http://www.playonline.com/ff11/polnews/news28100.shtml</link>
                <description><![CDATA[下記日時におきまして、ファイナルファンタジーXIのメンテナンス作業を実施いたします。]]></description>
                <dc:date>2026-12-11T14:00+09:00</dc:date>
              </item>
              <item rdf:about="http://www.playonline.com/ff11/polnews/news28101.shtml">
                <title>12月バージョンアップのお知らせ</title>
                <link>http://www.playonline.com/ff11/polnews/news28101.shtml</link>
                <description>アンバスケードの更新を実施しました。</description>
                <dc:date>2026-12-10T17:00+09:00</dc:date>
              </item>
            </rdf:RDF>
            "#;
            let jp_topics_rdf = r#"
            <rdf:RDF>
              <item rdf:about="http://www.playonline.com/pcd/topics/ff11/detail/22000/detail.html">
                <title>2026年12月ログインキャンペーン開催！</title>
                <link>http://www.playonline.com/pcd/topics/ff11/detail/22000/detail.html</link>
                <description>ポイントを集めて豪華アイテムと交換しよう！</description>
                <dc:date>2026-12-09T17:00+09:00</dc:date>
              </item>
              <item rdf:about="http://www.playonline.com/ff11/polnews/news28101.shtml">
                <title>12月バージョンアップのお知らせ</title>
                <link>javascript:alert(1)</link>
                <description>重複アイテム</description>
                <dc:date>2026-12-10T17:00+09:00</dc:date>
              </item>
            </rdf:RDF>
            "#;

            let pol_items = parse_rss_items_for(jp_news_rdf, true);
            let topic_items = parse_rss_items_for(jp_topics_rdf, true);
            assert_eq!(pol_items[0].kind, NewsKind::Maintenance);
            assert_eq!(pol_items[0].date, "12月11日");
            assert_eq!(pol_items[1].kind, NewsKind::Update);
            assert_eq!(topic_items[0].kind, NewsKind::Event);
            assert_eq!(topic_items[1].url, DEFAULT_POL_NEWS_URL_JA);

            let merged = merge_and_dedup_news(pol_items, topic_items, 12);
            assert_eq!(merged.len(), 3, "duplicate title/url across feeds must be deduplicated");
            assert_eq!(merged[0].kind, NewsKind::Maintenance);
            assert_eq!(merged[1].kind, NewsKind::Event);
            assert_eq!(merged[2].kind, NewsKind::Update);
        });
    }

    #[test]
    fn strips_bidi_overrides_control_chars_and_blocks_malicious_rss_links() {
        with_test_japanese(false, || {
            let malicious = "\
            <rss><channel>\
              <item>\
                <title>Urgent \u{202E}txt.exe&#x202D;\x07\u{2066}Notice\u{2069}</title>\
                <link>javascript:alert(1)</link>\
                <description>Click \u{202E}here\x1b[31m now</description>\
              </item>\
              <item>\
                <title>Phish Link</title>\
                <link>https://playonline.com.evil.example/login</link>\
                <description>Bad host</description>\
              </item>\
            </channel></rss>";
            let items = parse_rss_items_for(malicious, false);
            assert_eq!(items.len(), 2);
            assert_eq!(items[0].title, "Urgent txt.exeNotice");
            assert!(!items[0].title.chars().any(is_forbidden_bidi_or_control));
            assert!(!items[0].teaser.chars().any(is_forbidden_bidi_or_control));
            assert_eq!(items[0].url, DEFAULT_POL_NEWS_URL_EN);
            assert_eq!(items[1].url, DEFAULT_POL_NEWS_URL_EN);
        });
    }

    #[test]
    fn shorten_pub_date_handles_multibyte_utf8_at_day_boundary_without_panicking() {
        // `'日'` spans bytes 9..12; slicing `&raw[8..10]` previously panicked!
        assert_eq!(shorten_pub_date_for("2026/12/1日", false), "2026/12/1日");
        assert_eq!(shorten_pub_date_for("2026/12/1日", true), "2026/12/1日");
        assert_eq!(shorten_pub_date_for("2026/1月/1日", false), "2026/1月/1日");
        assert_eq!(shorten_pub_date_for("2026/12/01", false), "Dec 1");
        assert_eq!(shorten_pub_date_for("2026/12/01", true), "12月1日");
    }
}
