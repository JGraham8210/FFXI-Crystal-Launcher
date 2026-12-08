//! Public FFXIAH market quote lookup (world-strict stock and price parsing).

use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketQuote {
    pub item: String,
    pub price: Option<u64>,
    pub stock: Option<u32>,
    pub last_sale: bool,
    pub item_id: Option<u32>,
    pub stack: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketSearchResult {
    pub query: String,
    pub world_id: u8,
    pub stack: bool,
    pub items: Vec<MarketQuote>,
    pub truncated: bool,
}

const MAX_SEARCH_MATCHES: usize = 8;

/// Format a gil amount with thousands separators (e.g. `1,250,000`).
pub fn format_gil(amount: u64) -> String {
    let digits = amount.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        let rem = digits.len() - i;
        if i > 0 && rem.is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn fetch_https(url: &str, world_id: u8) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd
        .args([
            "-q",
            "--fail",
            "--silent",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "12",
            "--max-filesize",
            "2097152",
            "-H",
            "User-Agent: Crystal-Launcher/2",
            "--cookie",
            &format!("sid={world_id}"),
            url,
        ])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("FFXIAH request failed ({})", out.status));
    }
    String::from_utf8(out.stdout).map_err(|_| "FFXIAH returned non-UTF-8 response".into())
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Search FFXIAH for `query` (item name or numeric item ID) on `world_id` and return up to
/// `MAX_SEARCH_MATCHES` matching items fetched in parallel.
pub fn fetch_search_results(
    query: &str,
    world_id: u8,
    stack: bool,
) -> Result<MarketSearchResult, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("Enter an item name to look up.".into());
    }

    // Numeric item ID skips search entirely.
    if let Ok(item_id) = trimmed.parse::<u32>() {
        let html = fetch_https(&item_page_url(item_id, stack), world_id)?;
        let name = extract_item_heading(&html).unwrap_or_else(|| format!("Item #{item_id}"));
        let quote = parse_item_quote(item_id, &name, world_id, stack, &html);
        return Ok(MarketSearchResult {
            query: trimmed.to_string(),
            world_id,
            stack,
            items: vec![quote],
            truncated: false,
        });
    }

    // FFXIAH `/search/item?q=...` either 302-redirects straight to `/item/<id>/...` on an exact
    // match, or returns an HTML `<table class='stdtbl stdlist'>` of matching `/item/<id>/` rows.
    let search_url = format!(
        "https://www.ffxiah.com/search/item?q={}",
        percent_encode(trimmed)
    );
    let page = fetch_https(&search_url, world_id)?;

    if let Some(direct_id) = extract_direct_item_id(&page) {
        let html = if stack {
            fetch_https(&item_page_url(direct_id, true), world_id)?
        } else {
            page
        };
        let name = extract_item_heading(&html).unwrap_or_else(|| trimmed.to_string());
        let quote = parse_item_quote(direct_id, &name, world_id, stack, &html);
        return Ok(MarketSearchResult {
            query: trimmed.to_string(),
            world_id,
            stack,
            items: vec![quote],
            truncated: false,
        });
    }

    let (hits, truncated) = parse_search_hits(&page, MAX_SEARCH_MATCHES);
    if hits.is_empty() {
        return Err(format!("No FFXIAH match for '{trimmed}'."));
    }

    let items: Vec<MarketQuote> = std::thread::scope(|scope| {
        let handles: Vec<_> = hits
            .iter()
            .map(|(item_id, fallback_name)| {
                let item_id = *item_id;
                let fallback_name = fallback_name.clone();
                scope.spawn(move || match fetch_https(&item_page_url(item_id, stack), world_id) {
                    Ok(html) => {
                        let name = extract_item_heading(&html).unwrap_or(fallback_name);
                        parse_item_quote(item_id, &name, world_id, stack, &html)
                    }
                    Err(_) => MarketQuote {
                        item: fallback_name,
                        price: None,
                        stock: None,
                        last_sale: false,
                        item_id: Some(item_id),
                        stack,
                    },
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    Ok(MarketSearchResult {
        query: trimmed.to_string(),
        world_id,
        stack,
        items,
        truncated,
    })
}

/// Search FFXIAH for `query` (item name or numeric item ID) on `world_id` and return the top
/// matched item's live price & stock.
pub fn fetch_quote(query: &str, world_id: u8, stack: bool) -> Result<MarketQuote, String> {
    let mut res = fetch_search_results(query, world_id, stack)?;
    res.items
        .drain(..)
        .next()
        .ok_or_else(|| format!("No FFXIAH match for '{}'.", query.trim()))
}

fn item_page_url(item_id: u32, stack: bool) -> String {
    if stack {
        format!("https://www.ffxiah.com/item/{item_id}/?stack=1")
    } else {
        format!("https://www.ffxiah.com/item/{item_id}/")
    }
}

fn extract_direct_item_id(html: &str) -> Option<u32> {
    extract_u64_after(html, "Item.id =").and_then(|v| u32::try_from(v).ok())
}

fn extract_item_heading(html: &str) -> Option<String> {
    let start = html.find("<h1>")? + 4;
    let end = html[start..].find("</h1>")?;
    let clean = strip_tags(&html[start..start + end]);
    let trimmed = clean.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("Item Search") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Extract up to `max_hits` unique `(item_id, item_name)` pairs from FFXIAH's HTML item search
/// result table, deduplicating single/stack links per item ID and returning whether more matched.
pub fn parse_search_hits(html: &str, max_hits: usize) -> (Vec<(u32, String)>, bool) {
    let scope = html
        .find("stdlist")
        .map(|i| &html[i..])
        .unwrap_or(html);
    let mut cursor = scope;
    let mut hits: Vec<(u32, String, bool)> = Vec::new();
    let mut truncated = false;
    while let Some(pos) = cursor.find("/item/") {
        let after = &cursor[pos + 6..];
        let id_end = after
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if id_end == 0 {
            cursor = after;
            continue;
        }
        let Ok(id) = after[..id_end].parse::<u32>() else {
            cursor = after;
            continue;
        };
        let rest = &after[id_end..];
        let Some(tag_close) = rest.find('>') else {
            break;
        };
        let href_tail = &rest[..tag_close];
        let is_stack_link = href_tail.contains("stack=1");
        let text_area = &rest[tag_close + 1..];
        let Some(a_end) = text_area.find("</a>") else {
            cursor = rest;
            continue;
        };
        let name = strip_tags(&text_area[..a_end]).trim().to_string();
        if !name.is_empty() {
            if let Some(existing) = hits.iter_mut().find(|(eid, _, _)| *eid == id) {
                // Prefer the single-item link name over a stack-only link entry.
                if existing.2 && !is_stack_link {
                    existing.1 = name;
                    existing.2 = false;
                }
            } else if hits.len() < max_hits {
                hits.push((id, name, is_stack_link));
            } else {
                truncated = true;
                break;
            }
        }
        cursor = &text_area[a_end + 4..];
    }
    (hits.into_iter().map(|(id, name, _)| (id, name)).collect(), truncated)
}

/// Extract the first `(item_id, item_name)` from FFXIAH's HTML item search result table.
pub fn parse_first_search_hit(html: &str) -> Option<(u32, String)> {
    parse_search_hits(html, 1).0.into_iter().next()
}

fn strip_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.replace("&amp;", "&")
        .replace("&#039;", "'")
        .replace("&quot;", "\"")
}

pub fn parse_item_quote(
    item_id: u32,
    item_name: &str,
    expected_world: u8,
    stack: bool,
    html: &str,
) -> MarketQuote {
    let world_matches = html.contains(&format!("Site.sid = \"{expected_world}\""))
        || html.contains(&format!("Site.sid = '{expected_world}'"))
        || html.contains(&format!("Site.sid = {expected_world}"))
        || html.contains(&format!("sid={expected_world}"))
        || html.contains(&format!("\"sid\":{expected_world}"))
        || html.contains(&format!("server_id = {expected_world}"));

    if !world_matches {
        return MarketQuote {
            item: item_name.to_string(),
            price: None,
            stock: None,
            last_sale: false,
            item_id: Some(item_id),
            stack,
        };
    }

    let stock = extract_u32_after(html, "Stock</td>")
        .or_else(|| extract_u32_after(html, "In Stock"));
    let median = extract_u64_after(html, "Median</td>");
    let last_sale_price = html
        .find("Item.sales")
        .and_then(|i| extract_u64_after(&html[i..], "\"price\":"))
        .or_else(|| extract_u64_after(html, "\"price\":"));
    let (price, last_sale) = match (median, last_sale_price) {
        (Some(m), _) => (Some(m), false),
        (None, Some(ls)) => (Some(ls), true),
        (None, None) => (None, false),
    };

    MarketQuote {
        item: item_name.to_string(),
        price,
        stock,
        last_sale,
        item_id: Some(item_id),
        stack,
    }
}

fn extract_u64_after(haystack: &str, marker: &str) -> Option<u64> {
    let idx = haystack.find(marker)?;
    let tail = &haystack[idx + marker.len()..];
    let mut digits = String::new();
    let mut started = false;
    for ch in tail.chars().take(64) {
        if ch.is_ascii_digit() {
            started = true;
            digits.push(ch);
        } else if ch == ',' && started {
            continue;
        } else if started {
            break;
        }
    }
    digits.parse().ok()
}

fn extract_u32_after(haystack: &str, marker: &str) -> Option<u32> {
    extract_u64_after(haystack, marker).and_then(|v| u32::try_from(v).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn world_must_match_before_reporting_stock_and_price() {
        // Matches real live FFXIAH markup (`Site.sid = "28";`, `<span class=stock>`, `<span class=number-format>`).
        let html = r#"
            <script>
                Item.id = '2488';
                Item.sales = [{"saleon":1795814284,"price":4000}];
                Site.sid = "28";
                Site.server = "Asura";
            </script>
            <h1>Alexandrite</h1>
            <tr><td>Stock</td><td><span class=stock>12</span></td></tr>
            <tr><td>Median</td><td><span class=number-format>3,500</span></td></tr>
        "#;
        assert_eq!(extract_direct_item_id(html), Some(2488));
        assert_eq!(extract_item_heading(html).as_deref(), Some("Alexandrite"));

        let ok = parse_item_quote(2488, "Alexandrite", 28, false, html);
        assert_eq!(ok.price, Some(3_500));
        assert_eq!(ok.stock, Some(12));
        assert!(!ok.last_sale);

        let wrong_world = parse_item_quote(2488, "Alexandrite", 1, false, html);
        assert_eq!(wrong_world.price, None);
        assert_eq!(wrong_world.stock, None);
    }

    #[test]
    fn parses_real_ffxiah_search_table_and_prefers_single_over_stack_link() {
        let html = r#"
            <table class='stdtbl stdlist' width=100%>
                <td><a class=ucwords href='http://www.ffxiah.com/item/1455//?stack=1'>1 <span class=shl>Byne</span> Bill</a> x99</td>
                <td><a class=ucwords href='http://www.ffxiah.com/item/1455/'>1 <span class=shl>Byne</span> Bill</a></td>
                <td><a class=ucwords href='http://www.ffxiah.com/item/1456/'>100 <span class=shl>Byne</span> Bill</a></td>
            </table>
        "#;
        assert_eq!(
            parse_first_search_hit(html),
            Some((1455, "1 Byne Bill".to_string()))
        );
        let (multi, trunc) = parse_search_hits(html, 8);
        assert!(!trunc);
        assert_eq!(
            multi,
            vec![
                (1455, "1 Byne Bill".to_string()),
                (1456, "100 Byne Bill".to_string()),
            ]
        );
        let (capped, trunc2) = parse_search_hits(html, 1);
        assert!(trunc2);
        assert_eq!(capped.len(), 1);
        assert_eq!(format_gil(0), "0");
        assert_eq!(format_gil(3500), "3,500");
        assert_eq!(format_gil(1_250_000), "1,250,000");
    }
}
