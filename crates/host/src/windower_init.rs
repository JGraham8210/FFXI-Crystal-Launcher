//! Windower 4 `scripts/init.txt` + `<initcommand>` + confined recursive `exec` scanner and
//! case-insensitive file/bootstrap helpers.
//!
//! `Hook.dll` executes startup items strictly in order:
//! `mmf.init_command` -> `mmf.init_plugins` -> `mmf.init_addons` -> `exec scripts/init.txt`.
//! Scanning `<initcommand>` + `scripts/init.txt` (including confined `exec` chains) lets
//! `build_windower_mmf` deduplicate `<autoload>` entries so `scripts/init.txt` remains
//! authoritative and packet-hook load order is never preempted.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Maximum `exec` recursion depth while scanning `scripts/init.txt`.
const MAX_EXEC_DEPTH: usize = 8;
/// Maximum cumulative bytes read across `scripts/init.txt` and all recursively `exec`'d scripts (1 MiB).
const MAX_TOTAL_SCRIPT_BYTES: usize = 1024 * 1024;

/// Default `scripts/init.txt` matching what `Windower.exe` generates on its first launch.
const DEFAULT_WINDOWER_INIT_TXT: &str = concat!(
    "keyboard_allowmmf 1\r\n",
    "console_position 15 50\r\n",
    "console_color 255 255 0 0\r\n",
    "console_displayactivity 1\r\n",
    "console_fadedelay 3500\r\n",
    "console_screendir screenshots\r\n",
    "bind f12 showfps\r\n",
    "bind sysrq screenshot jpg hide\r\n",
    "bind ^v paste\r\n",
);

/// Ordered plugins and Lua addons discovered in `<initcommand>` and `scripts/init.txt`
/// (including confined recursive `exec` sub-scripts).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowerInitLoads {
    pub plugins: Vec<String>,
    pub addons: Vec<String>,
}

impl WindowerInitLoads {
    pub fn loads_plugin(&self, name: &str) -> bool {
        let needle = strip_dll_suffix(name.trim());
        !needle.is_empty() && self.plugins.iter().any(|p| p.eq_ignore_ascii_case(needle))
    }

    pub fn loads_addon(&self, name: &str) -> bool {
        let needle = name.trim();
        !needle.is_empty() && self.addons.iter().any(|a| a.eq_ignore_ascii_case(needle))
    }

    fn push_plugin(&mut self, raw: &str) {
        let norm = strip_dll_suffix(raw.trim());
        if !norm.is_empty() && !self.plugins.iter().any(|p| p.eq_ignore_ascii_case(norm)) {
            self.plugins.push(norm.to_string());
        }
    }

    fn push_addon(&mut self, raw: &str) {
        let norm = raw.trim();
        if !norm.is_empty() && !self.addons.iter().any(|a| a.eq_ignore_ascii_case(norm)) {
            self.addons.push(norm.to_string());
        }
    }
}

/// Strip a trailing `.dll` extension case-insensitively.
pub fn strip_dll_suffix(name: &str) -> &str {
    if name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(".dll") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// Locate a direct child directory under `base` case-insensitively.
pub fn find_dir_case_insensitive(base: &Path, name: &str) -> Option<PathBuf> {
    let exact = base.join(name);
    if exact.is_dir() {
        return Some(exact);
    }
    std::fs::read_dir(base).ok()?.find_map(|entry| {
        let path = entry.ok()?.path();
        let fname = path.file_name()?.to_str()?;
        (fname.eq_ignore_ascii_case(name) && path.is_dir()).then_some(path)
    })
}

/// Locate a relative file path under `base`, matching each path segment case-insensitively
/// so both Windows NTFS and case-sensitive Linux Wine/Proton filesystems behave identically.
pub fn find_file_case_insensitive(base: &Path, segments: &[&str]) -> Option<PathBuf> {
    if segments.is_empty() {
        return None;
    }
    let mut cur = base.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        let exact = cur.join(seg);
        let exact_matches = if is_last { exact.is_file() } else { exact.is_dir() };
        if exact_matches {
            cur = exact;
            continue;
        }
        let found = std::fs::read_dir(&cur).ok()?.find_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?;
            if !name.eq_ignore_ascii_case(seg) {
                return None;
            }
            let ok = if is_last { path.is_file() } else { path.is_dir() };
            ok.then_some(path)
        })?;
        cur = found;
    }
    Some(cur)
}

/// Ensure standard Windower 4 runtime folders (`scripts/`, `screenshots/`, `videos/`) and default
/// `scripts/init.txt` exist (matched case-insensitively so Linux/Wine installs with `Scripts/` or
/// `Init.txt` never get duplicates). Never overwrites an existing file.
pub fn ensure_windower_default_files(windower_dir: &Path) {
    if !windower_dir.is_dir() {
        return;
    }
    let scripts_dir = match find_dir_case_insensitive(windower_dir, "scripts") {
        Some(existing) => existing,
        None => {
            let p = windower_dir.join("scripts");
            let _ = std::fs::create_dir_all(&p);
            p
        }
    };
    for folder in ["screenshots", "videos"] {
        if find_dir_case_insensitive(windower_dir, folder).is_none() {
            let _ = std::fs::create_dir_all(windower_dir.join(folder));
        }
    }
    if find_file_case_insensitive(&scripts_dir, &["init.txt"]).is_none() {
        let dst = scripts_dir.join("init.txt");
        if std::fs::symlink_metadata(&dst).is_err() {
            use std::io::Write as _;
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst)
            {
                let _ = file.write_all(DEFAULT_WINDOWER_INIT_TXT.as_bytes());
            }
        }
    }
}

/// Tokenize one Windower command statement on whitespace, honoring double-quoted segments.
fn tokenize_statement(stmt: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in stmt.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Resolve an `exec <target>` script path strictly confined to `scripts_dir` (blocking absolute
/// paths, drive letters, `..` traversal, and symlink escape outside `scripts_dir`).
fn resolve_confined_exec_script(
    scripts_dir: &Path,
    canon_scripts: &Path,
    raw_target: &str,
) -> Option<PathBuf> {
    let trimmed = raw_target.trim().trim_matches('"');
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
    {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        return None;
    }

    let candidate = find_file_case_insensitive(scripts_dir, &segs).or_else(|| {
        let last = *segs.last()?;
        if last.contains('.') {
            return None;
        }
        let with_txt = format!("{last}.txt");
        let mut alt = segs.clone();
        *alt.last_mut()? = with_txt.as_str();
        find_file_case_insensitive(scripts_dir, &alt)
    })?;

    let canon = std::fs::canonicalize(&candidate).ok()?;
    (canon.starts_with(canon_scripts) && canon.is_file()).then_some(canon)
}

fn read_script_capped(path: &Path, remaining_bytes: &mut usize) -> Option<String> {
    use std::io::Read as _;

    if *remaining_bytes == 0 {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > *remaining_bytes as u64 {
        return None;
    }
    let limit = *remaining_bytes;
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(limit));
    let read = file
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if read > limit {
        *remaining_bytes = 0;
        return None;
    }
    *remaining_bytes -= read;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Strip a `//` comment from a single Windower script line outside double-quoted strings,
/// treating `//` as a comment only at line start or immediately after whitespace (so URLs like
/// `https://...` and quoted commands like `bind ^t "input //gs c toggle"` stay intact).
fn strip_script_comment(raw_line: &str) -> &str {
    let mut in_quotes = false;
    let mut prev_ws = true;
    for (idx, ch) in raw_line.char_indices() {
        if !in_quotes && prev_ws && ch == '/' && raw_line[idx..].starts_with("//") {
            return &raw_line[..idx];
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            prev_ws = false;
        } else {
            prev_ws = ch.is_ascii_whitespace();
        }
    }
    raw_line
}

/// Split a Windower script line into `;`-separated statements outside double-quoted strings so
/// `bind`/`alias` strings containing `;` (e.g. `bind ^r "lua unload gearswap; lua load gearswap"`)
/// are never misinterpreted as top-level startup loads.
fn split_statements_quote_aware(line: &str) -> Vec<&str> {
    let mut stmts = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                stmts.push(&line[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    stmts.push(&line[start..]);
    stmts
}

fn parse_script_text(
    text: &str,
    scripts_ctx: Option<(&Path, &Path)>,
    depth: usize,
    remaining_bytes: &mut usize,
    visited: &mut HashSet<PathBuf>,
    out: &mut WindowerInitLoads,
) {
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for raw_line in body.lines() {
        let line = strip_script_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        for stmt in split_statements_quote_aware(line) {
            let tokens = tokenize_statement(stmt);
            let Some(cmd) = tokens.first().map(String::as_str) else {
                continue;
            };
            if cmd.eq_ignore_ascii_case("load") {
                if let Some(plugin) = tokens.get(1) {
                    out.push_plugin(plugin);
                }
            } else if cmd.eq_ignore_ascii_case("lua") {
                if let (Some(sub), Some(addon)) = (tokens.get(1), tokens.get(2))
                    && (sub.eq_ignore_ascii_case("load")
                        || sub.eq_ignore_ascii_case("l")
                        || sub.eq_ignore_ascii_case("reload")
                        || sub.eq_ignore_ascii_case("r"))
                {
                    out.push_addon(addon);
                }
            } else if cmd.eq_ignore_ascii_case("exec")
                && depth < MAX_EXEC_DEPTH
                && *remaining_bytes > 0
                && let Some(target) = tokens.get(1)
                && let Some((scripts_dir, canon_scripts)) = scripts_ctx
                && let Some(canon_path) =
                    resolve_confined_exec_script(scripts_dir, canon_scripts, target)
                && visited.insert(canon_path.clone())
                && let Some(sub_text) = read_script_capped(&canon_path, remaining_bytes)
            {
                parse_script_text(
                    &sub_text,
                    scripts_ctx,
                    depth + 1,
                    remaining_bytes,
                    visited,
                    out,
                );
            }
        }
    }
}

/// Scan `<initcommand>` (if present) and `scripts/init.txt` (case-insensitive, symlink-confined
/// to `scripts/`), recursively following `exec <sub.txt>` chains confined to `scripts/`
/// (max depth 8, cycle-safe, cumulative 1 MiB cap).
pub fn scan_windower_init_loads(
    windower_dir: &Path,
    init_command: Option<&str>,
) -> WindowerInitLoads {
    let mut out = WindowerInitLoads::default();
    let mut visited = HashSet::new();
    let mut remaining_bytes = MAX_TOTAL_SCRIPT_BYTES;

    let scripts_dir = find_dir_case_insensitive(windower_dir, "scripts");
    let canon_scripts = scripts_dir
        .as_deref()
        .and_then(|d| std::fs::canonicalize(d).ok());
    let scripts_ctx = scripts_dir.as_deref().zip(canon_scripts.as_deref());

    if let Some(cmd) = init_command.map(str::trim).filter(|s| !s.is_empty()) {
        parse_script_text(
            cmd,
            scripts_ctx,
            0,
            &mut remaining_bytes,
            &mut visited,
            &mut out,
        );
    }

    if let Some((sdir, canon_scripts)) = scripts_ctx
        && let Some(init_path) = find_file_case_insensitive(sdir, &["init.txt"])
        && let Ok(canon_init) = std::fs::canonicalize(&init_path)
        && canon_init.starts_with(canon_scripts)
        && canon_init.is_file()
        && visited.insert(canon_init.clone())
        && let Some(text) = read_script_capped(&canon_init, &mut remaining_bytes)
    {
        parse_script_text(
            &text,
            scripts_ctx,
            0,
            &mut remaining_bytes,
            &mut visited,
            &mut out,
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crystal-winit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_chained_statements_comments_dll_suffix_and_recursive_exec_in_order() {
        let dir = temp_dir("order");
        let scripts = dir.join("Scripts");
        std::fs::create_dir_all(scripts.join("Sub")).unwrap();
        std::fs::write(
            scripts.join("Init.txt"),
            concat!(
                "\u{FEFF}// load CommentedPlugin\r\n",
                "load FFXIDB.dll; wait 1; lua load GearSwap // inline comment\r\n",
                "exec Sub/Custom.txt\r\n",
                "lua r Shortcuts; lua l xiris\r\n",
            ),
        )
        .unwrap();
        std::fs::write(
            scripts.join("Sub").join("custom.txt"),
            "load Config; lua reload PacketFlow; load ffxidb\r\n",
        )
        .unwrap();

        let loads = scan_windower_init_loads(&dir, Some("load Timers.DLL; lua l Send"));
        assert_eq!(loads.plugins, vec!["Timers", "FFXIDB", "Config"]);
        assert_eq!(
            loads.addons,
            vec!["Send", "GearSwap", "PacketFlow", "Shortcuts", "xiris"]
        );
        assert!(loads.loads_plugin("ffxidb"));
        assert!(loads.loads_plugin("FFXIDB.dll"));
        assert!(loads.loads_addon("packetflow"));
        assert!(!loads.loads_plugin("CommentedPlugin"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_blocks_cycles_enforces_depth_limit_and_confines_to_scripts_dir() {
        let dir = temp_dir("safety");
        let scripts = dir.join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(dir.join("outside.txt"), "load OutsidePlugin\r\n").unwrap();

        // Cycle: init.txt -> a.txt -> b.txt -> a.txt, plus traversal escape attempt.
        std::fs::write(
            scripts.join("init.txt"),
            "exec ../outside.txt\r\nexec /etc/passwd\r\nexec C:\\evil.txt\r\nexec a.txt\r\n",
        )
        .unwrap();
        std::fs::write(scripts.join("a.txt"), "load Alpha\r\nexec b.txt\r\n").unwrap();
        std::fs::write(
            scripts.join("b.txt"),
            "lua load Beta\r\nexec a.txt\r\nexec init.txt\r\n",
        )
        .unwrap();

        let loads = scan_windower_init_loads(&dir, None);
        assert_eq!(loads.plugins, vec!["Alpha"]);
        assert_eq!(loads.addons, vec!["Beta"]);
        assert!(!loads.loads_plugin("OutsidePlugin"));

        // Depth limit (MAX_EXEC_DEPTH = 8): chain d0..d10 stops before d9/d10.
        for i in 0..=10 {
            let body = if i < 10 {
                format!("lua load Addon{i}\r\nexec d{}.txt\r\n", i + 1)
            } else {
                format!("lua load Addon{i}\r\n")
            };
            std::fs::write(scripts.join(format!("d{i}.txt")), body).unwrap();
        }
        std::fs::write(scripts.join("init.txt"), "exec d0.txt\r\n").unwrap();
        let deep = scan_windower_init_loads(&dir, None);
        assert!(deep.loads_addon("Addon0"));
        assert!(deep.loads_addon("Addon7"));
        assert!(!deep.loads_addon("Addon9"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_windower_default_files_respects_mixed_case_scripts_and_init_txt() {
        let dir = temp_dir("case");
        let scripts = dir.join("Scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(scripts.join("Init.txt"), "load MyPlugin\r\n").unwrap();

        ensure_windower_default_files(&dir);
        let root_scripts: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.eq_ignore_ascii_case("scripts"))
            .collect();
        assert_eq!(
            root_scripts,
            vec!["Scripts"],
            "must not create duplicate lowercase scripts/ beside existing Scripts/"
        );
        let init_entries: Vec<String> = std::fs::read_dir(&scripts)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.eq_ignore_ascii_case("init.txt"))
            .collect();
        assert_eq!(
            init_entries,
            vec!["Init.txt"],
            "must not create duplicate lowercase init.txt beside existing Init.txt"
        );
        assert_eq!(
            std::fs::read_to_string(scripts.join("Init.txt")).unwrap(),
            "load MyPlugin\r\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_init_txt_pointing_outside_scripts_dir_is_rejected() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink-init");
        let scripts = dir.join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, "load EscapedInitPlugin\r\n").unwrap();
        symlink(&outside, scripts.join("init.txt")).unwrap();

        let loads = scan_windower_init_loads(&dir, None);
        assert!(
            !loads.loads_plugin("EscapedInitPlugin"),
            "symlinked scripts/init.txt escaping scripts/ must be rejected"
        );
        assert!(loads.plugins.is_empty());

        // An internal symlink staying inside `scripts/` remains valid.
        let _ = std::fs::remove_file(scripts.join("init.txt"));
        let internal = scripts.join("real_init.txt");
        std::fs::write(&internal, "load InternalPlugin\r\n").unwrap();
        symlink(&internal, scripts.join("init.txt")).unwrap();
        let ok_loads = scan_windower_init_loads(&dir, None);
        assert!(ok_loads.loads_plugin("InternalPlugin"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_windower_default_files_never_follows_dangling_init_symlink() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("dangling-init-symlink");
        let scripts = dir.join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();

        let outside_target = dir.join("should_never_be_created.txt");
        let init_link = scripts.join("init.txt");
        symlink(&outside_target, &init_link).unwrap();
        assert!(!outside_target.exists());
        assert!(std::fs::symlink_metadata(&init_link).is_ok());

        ensure_windower_default_files(&dir);
        assert!(
            !outside_target.exists(),
            "dangling scripts/init.txt symlink must never be followed to create target file"
        );
        assert!(
            std::fs::symlink_metadata(&init_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // Removing the dangling symlink lets normal default creation succeed.
        std::fs::remove_file(&init_link).unwrap();
        ensure_windower_default_files(&dir);
        assert_eq!(
            std::fs::read_to_string(&init_link).unwrap(),
            DEFAULT_WINDOWER_INIT_TXT
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cumulative_byte_budget_caps_total_bytes_across_exec_fanout() {
        let dir = temp_dir("budget");
        let scripts = dir.join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(
            scripts.join("init.txt"),
            "exec part1.txt\r\nexec part2.txt\r\nexec part3.txt\r\n",
        )
        .unwrap();

        // Each sub-script is 400 KiB (< 1 MiB individually), so 3 x 400 KiB = 1.2 MiB > 1 MiB cap.
        let pad = format!("// {}\r\n", "x".repeat(400 * 1024));
        std::fs::write(scripts.join("part1.txt"), format!("load Part1\r\n{pad}")).unwrap();
        std::fs::write(scripts.join("part2.txt"), format!("load Part2\r\n{pad}")).unwrap();
        std::fs::write(scripts.join("part3.txt"), format!("load Part3\r\n{pad}")).unwrap();

        let loads = scan_windower_init_loads(&dir, None);
        assert!(loads.loads_plugin("Part1"));
        assert!(loads.loads_plugin("Part2"));
        assert!(
            !loads.loads_plugin("Part3"),
            "cumulative 1 MiB script byte budget must stop fan-out before reading 1.2 MiB"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quote_aware_semicolon_and_comment_parsing_ignores_quoted_binds_aliases_and_urls() {
        let dir = temp_dir("quotes");
        let scripts = dir.join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(scripts.join("sub.txt"), "load SubOnlyPlugin\r\n").unwrap();
        std::fs::write(
            scripts.join("init.txt"),
            concat!(
                "  // load IndentedCommentPlugin\r\n",
                "bind ^r \"lua unload gearswap; lua load gearswap\"\r\n",
                "alias reloadall \"unload FFXIDB; load FFXIDB; exec sub.txt\"\r\n",
                "bind ^t \"input //gs c toggle\"; lua load RealAfterQuotedSlash // trailing; lua load CommentedOut\r\n",
                "echo https://example.com; lua load AfterUrl\r\n",
            ),
        )
        .unwrap();

        let loads = scan_windower_init_loads(&dir, None);
        assert!(
            !loads.loads_addon("gearswap"),
            "quoted `; lua load gearswap` inside bind must not register as a startup load"
        );
        assert!(
            !loads.loads_plugin("FFXIDB"),
            "quoted `; load FFXIDB` inside alias must not register as a startup load"
        );
        assert!(
            !loads.loads_plugin("SubOnlyPlugin"),
            "quoted `; exec sub.txt` inside alias must not be executed"
        );
        assert!(!loads.loads_plugin("IndentedCommentPlugin"));
        assert!(!loads.loads_addon("CommentedOut"));
        assert_eq!(loads.addons, vec!["RealAfterQuotedSlash", "AfterUrl"]);
        assert!(loads.plugins.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
