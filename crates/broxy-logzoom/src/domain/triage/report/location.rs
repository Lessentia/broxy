use super::{RepoLoc, SourceLoc};

/// Extracts a repo-anchored `path:line[:col]` or `File "<repo>", line N` coordinate.
/// Rejects non-repo paths and `HH:MM:SS` timestamps so they never shadow real coordinates.
pub(in super::super) fn extract_repo_location(line: &str) -> Option<RepoLoc> {
    if let Some(loc) = shell_location(line) {
        return Some(loc);
    }
    for token in line.split_whitespace() {
        let clean = token
            .trim_matches(|c: char| {
                matches!(c, '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';')
            })
            .trim_end_matches([':', '.']);
        let parts: Vec<&str> = clean.split(':').collect();
        if let Some((last, head)) = parts.split_last()
            && !head.is_empty()
            && let Ok(n) = last.parse::<usize>()
            && n > 0
        {
            if let Some((prev, prefix)) = head.split_last()
                && !prefix.is_empty()
                && let Ok(p) = prev.parse::<usize>()
                && p > 0
                && let Some(loc) = RepoLoc::new(&prefix.join(":"), p, Some(n))
            {
                return Some(loc);
            }
            if let Some(loc) = RepoLoc::new(&head.join(":"), n, None) {
                return Some(loc);
            }
        }
    }
    let (file, line_no, col_no) = parse_labeled_location(line);
    RepoLoc::new(&file?, line_no?, col_no)
}

// Bash prints the script before "line N". Bind only this exact prefix, never
// an arbitrary path mentioned later in the command's diagnostic text.
fn shell_location(line: &str) -> Option<RepoLoc> {
    let (script, rest) = line.trim_start().split_once(": line ")?;
    let (digits, _) = rest.split_once(": ")?;
    if !script.ends_with(".sh") || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    RepoLoc::new(script, digits.parse().ok()?, None)
}

/// Extracts a coordinate from `line`, strictly preferring repo-anchored paths over bare `line N`.
pub(in super::super) fn extract_location(line: &str) -> Option<SourceLoc> {
    if let Some(repo) = extract_repo_location(line) {
        return Some(repo.into_source_loc());
    }
    let (file, line_no, col_no) = parse_labeled_location(line);
    line_no.map(|n| SourceLoc {
        file,
        line: Some(n),
        col: col_no,
    })
}

fn parse_labeled_location(line: &str) -> (Option<String>, Option<usize>, Option<usize>) {
    let words: Vec<&str> = line.split_whitespace().collect();
    let (mut file, mut line_no, mut col_no) = (None, None, None);
    for pair in words.windows(2) {
        if let [label, raw_val] = pair {
            if label.eq_ignore_ascii_case("file") {
                file = safe_repo_path(
                    raw_val.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';')),
                );
            }
            let num = raw_val.trim_end_matches([',', ':', '.', ')']);
            if label.eq_ignore_ascii_case("line")
                && let Ok(n) = num.parse::<usize>()
                && n > 0
            {
                line_no = Some(n);
            } else if (label.eq_ignore_ascii_case("column") || label.eq_ignore_ascii_case("col"))
                && let Ok(n) = num.parse::<usize>()
                && n > 0
            {
                col_no = Some(n);
            }
        }
    }
    (file, line_no, col_no)
}

pub(in super::super) fn safe_repo_path(raw: &str) -> Option<String> {
    let p = raw.strip_prefix("./").unwrap_or(raw);
    if p.is_empty()
        || p.len() > 64
        || p.starts_with(['/', '~', '$', '.'])
        || p.contains("..")
        || p.contains(['\\', '@', ':'])
        || !p
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return None;
    }
    const ROOTS: &[&str] = &[
        "src/",
        "crates/",
        "tests/",
        "tools/",
        "docs/",
        "config/",
        "scripts/",
        "app/",
        "lib/",
        "pkg/",
        "cmd/",
        "migrations/",
    ];
    const EXTS: &[&str] = &[
        ".rs", ".py", ".ts", ".js", ".go", ".toml", ".yaml", ".yml", ".json", ".sql", ".sh", ".md",
    ];
    (ROOTS.iter().any(|r| p.starts_with(r))
        || (!p.contains('/') && EXTS.iter().any(|e| p.ends_with(e))))
    .then(|| p.to_owned())
}
