//! Live PlayOnline News RSS fetcher (WinHTTP on Windows, curl on Linux).
//!
//! Parses Square Enix's `https://www.playonline.com/ff11us/polnews/news.xml`
//! with an offline fallback so startup is never blocked.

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
    pub const fn label(self) -> &'static str {
        match self {
            Self::Update => "VERSION UPDATE",
            Self::Event => "CAMPAIGN",
            Self::Maintenance => "MAINTENANCE",
            Self::Topic => "PLAYONLINE",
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

const DEFAULT_POL_NEWS_URL: &str = "https://www.playonline.com/ff11us/index.shtml";
const MAX_NEWS_FEED_BYTES: u64 = 512 * 1024;

/// Fallback headlines shown immediately before live fetch completes (or offline).
pub fn fallback_news() -> Vec<NewsItem> {
    vec![
        NewsItem {
            kind: NewsKind::Update,
            date: "Latest".into(),
            title: "FINAL FANTASY XI Version Update Details".into(),
            teaser: "Ambuscade rotation refresh, job adjustments, and monthly campaign schedule.".into(),
            url: DEFAULT_POL_NEWS_URL.into(),
        },
        NewsItem {
            kind: NewsKind::Event,
            date: "Campaign".into(),
            title: "Alter Ego & Chain Experience Campaign".into(),
            teaser: "Bonus exemplar points, double seals, and special Unity Wanted dial campaigns.".into(),
            url: DEFAULT_POL_NEWS_URL.into(),
        },
        NewsItem {
            kind: NewsKind::Topic,
            date: "Crystal Launcher".into(),
            title: "Native GPUI · 3-Tier Eco · Instant Play · Private Servers (WIP)".into(),
            teaser: "Single-frame AutoLogin, Zero-GPU unfocused mode, in-process config virtualization.".into(),
            url: DEFAULT_POL_NEWS_URL.into(),
        },
    ]
}

/// Fetch live Square Enix PlayOnline RSS news strictly over HTTPS (never downgrading to port 80).
pub fn fetch_live_pol_news() -> Result<Vec<NewsItem>, String> {
    let xml = https_get_text("www.playonline.com", "/ff11us/polnews/news.xml")?;
    let items = parse_rss_items(&xml);
    if items.is_empty() {
        return Err("no <item> entries found in PlayOnline feed".into());
    }
    Ok(items)
}

/// RSS 1.0 (RDF) + RSS 2.0 `<item>` parser for PlayOnline's `news.xml`.
pub fn parse_rss_items(xml: &str) -> Vec<NewsItem> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<item") {
        let after_tag = &rest[start + 5..];
        // Distinguish `<item>` / `<item rdf:about="...">` from RDF `<items>`.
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
        let url = sanitize_news_url(&decode_xml_entities(&raw_link));
        let raw_date = extract_tag(block, "pubDate")
            .or_else(|| extract_tag(block, "dc:date"))
            .unwrap_or_default();
        let date = sanitize_rss_text(&shorten_pub_date(&decode_xml_entities(&raw_date)));
        let desc = extract_tag(block, "description").unwrap_or_default();
        let teaser = sanitize_rss_text(&strip_html_and_trim(&decode_xml_entities(&desc), 130));
        let kind = classify_news(&title);

        out.push(NewsItem {
            kind,
            date: if date.is_empty() { "Latest".into() } else { date },
            title,
            teaser: if teaser.is_empty() {
                "Read the full PlayOnline announcement for details.".into()
            } else {
                teaser
            },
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
    if lower.contains("maintenance") || lower.contains("recovery") || lower.contains("issue") {
        NewsKind::Maintenance
    } else if lower.contains("version update") || lower.contains("updated") {
        NewsKind::Update
    } else if lower.contains("campaign")
        || lower.contains("event")
        || lower.contains("bout")
        || lower.contains("login")
    {
        NewsKind::Event
    } else {
        NewsKind::Topic
    }
}

fn shorten_pub_date(raw: &str) -> String {
    // ISO-8601 (`dc:date`, e.g. "2026-11-18T08:00:00Z") -> "Nov 18"
    if raw.len() >= 10 && raw.as_bytes()[4] == b'-' && raw.as_bytes()[7] == b'-' {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        if let (Ok(m), Ok(d)) = (raw[5..7].parse::<usize>(), raw[8..10].parse::<u32>())
            && (1..=12).contains(&m)
        {
            return format!("{} {d}", MONTHS[m - 1]);
        }
    }
    // RFC-2822 (`pubDate`, e.g. "Tue, 18 Nov 2026 08:00:00 GMT") -> "Nov 18"
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() >= 4 {
        format!("{} {}", parts[2], parts[1])
    } else if raw.is_empty() {
        "Latest".into()
    } else {
        raw.chars().take(12).collect()
    }
}

fn strip_html_and_trim(raw: &str, max_chars: usize) -> String {
    let mut clean = String::with_capacity(raw.len().min(max_chars + 16));
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => {
                if ch.is_whitespace() {
                    if !clean.ends_with(' ') {
                        clean.push(' ');
                    }
                } else {
                    clean.push(ch);
                }
            }
            _ => {}
        }
        if clean.chars().count() >= max_chars {
            break;
        }
    }
    let trimmed = clean.trim().to_string();
    if trimmed.is_empty() {
        "Read the full PlayOnline announcement for details.".into()
    } else {
        trimmed
    }
}

fn decode_xml_entities(s: &str) -> String {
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

fn is_allowed_pol_news_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    [
        "playonline.com",
        "square-enix.com",
        "square-enix-games.com",
    ]
    .iter()
    .any(|dom| h == *dom || h.ends_with(&format!(".{dom}")))
}

fn is_allowed_pol_news_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host = authority.split(':').next().unwrap_or("");
    is_allowed_pol_news_host(host)
}

fn sanitize_news_url(raw: &str) -> String {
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
        DEFAULT_POL_NEWS_URL.into()
    }
}

#[cfg(windows)]
fn https_get_text(host: &str, path: &str) -> Result<String, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpQueryOption, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE,
    };
    const WINHTTP_OPTION_URL: u32 = 34;
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP: u32 = 2;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;

    let wide = |s: &str| -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    };

    unsafe {
        let ua = wide("CrystalLauncher/1.3");
        let session = WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        let _ = WinHttpSetTimeouts(session, 5_000, 6_000, 6_000, 8_000);
        let redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
        let _ = WinHttpSetOption(
            session,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&redirect_policy as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
        );

        let w_host = wide(host);
        let conn = WinHttpConnect(session, w_host.as_ptr(), 443, 0);
        if conn.is_null() {
            WinHttpCloseHandle(session);
            return Err("WinHttpConnect failed".into());
        }

        let w_get = wide("GET");
        let w_path = wide(path);
        let req = WinHttpOpenRequest(
            conn,
            w_get.as_ptr(),
            w_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            WINHTTP_FLAG_SECURE,
        );
        if req.is_null() {
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err("WinHttpOpenRequest failed".into());
        }

        let sent = WinHttpSendRequest(req, std::ptr::null(), 0, std::ptr::null_mut(), 0, 0, 0);
        if sent == 0 || WinHttpReceiveResponse(req, std::ptr::null_mut()) == 0 {
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err("WinHTTP HTTPS request failed".into());
        }

        let mut status_buf = [0u16; 16];
        let mut status_len = (status_buf.len() * 2) as u32;
        let status_ok = WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE,
            std::ptr::null(),
            status_buf.as_mut_ptr().cast(),
            &mut status_len,
            std::ptr::null_mut(),
        ) != 0;
        let status_code = status_ok
            .then(|| {
                let units = (status_len as usize / 2).min(status_buf.len());
                String::from_utf16_lossy(&status_buf[..units])
                    .trim_matches('\0')
                    .trim()
                    .parse::<u16>()
                    .ok()
            })
            .flatten();
        if status_code != Some(200) {
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err(format!("PlayOnline RSS returned HTTP {:?}", status_code));
        }

        let mut eff_buf = vec![0u16; 2048];
        let mut eff_len = (eff_buf.len() * 2) as u32;
        if WinHttpQueryOption(
            req,
            WINHTTP_OPTION_URL,
            eff_buf.as_mut_ptr().cast(),
            &mut eff_len,
        ) != 0
        {
            let units = (eff_len as usize / 2).min(eff_buf.len());
            let eff_url = String::from_utf16_lossy(&eff_buf[..units])
                .trim_matches('\0')
                .trim()
                .to_string();
            if !is_allowed_pol_news_https_url(&eff_url) {
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(session);
                return Err("Refused cross-domain redirect on PlayOnline RSS feed".into());
            }
        }

        let mut bytes = Vec::with_capacity(16 * 1024);
        let mut too_large = false;
        loop {
            let mut avail = 0u32;
            if WinHttpQueryDataAvailable(req, &mut avail) == 0 || avail == 0 {
                break;
            }
            let chunk_len = (avail as usize).min(16 * 1024);
            let mut buf = vec![0u8; chunk_len];
            let mut read = 0u32;
            if WinHttpReadData(req, buf.as_mut_ptr() as _, chunk_len as u32, &mut read) == 0
                || read == 0
            {
                break;
            }
            bytes.extend_from_slice(&buf[..read as usize]);
            if bytes.len() as u64 > MAX_NEWS_FEED_BYTES {
                too_large = true;
                break;
            }
        }

        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);

        if too_large {
            return Err("PlayOnline RSS feed exceeded size limit".into());
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

#[cfg(not(windows))]
fn https_get_text(host: &str, path: &str) -> Result<String, String> {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let url = format!("https://{host}{path}");
    if !is_allowed_pol_news_https_url(&url) {
        return Err("Refused untrusted RSS URL".into());
    }
    let curl = crate::release::system_curl()
        .ok_or_else(|| "System curl is required to fetch PlayOnline news".to_string())?;
    let mut child = Command::new(curl)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .args([
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "3",
            "--connect-timeout",
            "6",
            "--max-time",
            "8",
            "--max-filesize",
            &MAX_NEWS_FEED_BYTES.to_string(),
            "--write-out",
            "\n%{url_effective}",
            "--",
            &url,
        ])
        .spawn()
        .map_err(|e| format!("curl failed: {e}"))?;

    let cap = (MAX_NEWS_FEED_BYTES + 4096) as usize;
    let mut buf = Vec::with_capacity(16 * 1024);
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(cap as u64 + 1).read_to_end(&mut buf);
    }
    if buf.len() > cap {
        let _ = child.kill();
        let _ = child.wait();
        return Err("PlayOnline RSS response exceeded safety bound".into());
    }
    let status = child.wait().map_err(|e| format!("curl wait failed: {e}"))?;
    if !status.success() {
        return Err(format!("curl exited with {status}"));
    }

    let full = String::from_utf8_lossy(&buf);
    let (body, eff_url) = full.rsplit_once('\n').unwrap_or((&full, ""));
    if !eff_url.trim().is_empty() && !is_allowed_pol_news_https_url(eff_url.trim()) {
        return Err("Refused redirected PlayOnline RSS host".into());
    }
    Ok(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_playonline_rss_xml_cleanly() {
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

        let items = parse_rss_items(xml);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].kind, NewsKind::Update);
        assert_eq!(items[0].date, "Nov 18");
        assert_eq!(items[0].title, "November Version Update Details & Notes");
        assert!(items[0].teaser.contains("New Ambuscade foes"));
        assert_eq!(items[1].kind, NewsKind::Maintenance);

        // Live Square Enix PlayOnline RSS 1.0 (RDF) shape with `<items>` wrapper + `<item rdf:about=...>` + `<dc:date>`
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
        let rdf_items = parse_rss_items(rdf);
        assert_eq!(rdf_items.len(), 1);
        assert_eq!(rdf_items[0].date, "Nov 18");
        assert_eq!(rdf_items[0].kind, NewsKind::Update);
        assert_eq!(
            rdf_items[0].url,
            "https://www.playonline.com/ff11us/polnews/news27827.shtml"
        );
    }

    #[test]
    fn strips_bidi_overrides_control_chars_and_blocks_malicious_rss_links() {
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
        let items = parse_rss_items(malicious);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].title, "Urgent txt.exeNotice");
        assert!(!items[0].title.chars().any(is_forbidden_bidi_or_control));
        assert!(!items[0].teaser.chars().any(is_forbidden_bidi_or_control));
        assert_eq!(items[0].url, DEFAULT_POL_NEWS_URL);
        assert_eq!(items[1].url, DEFAULT_POL_NEWS_URL);
    }
}
