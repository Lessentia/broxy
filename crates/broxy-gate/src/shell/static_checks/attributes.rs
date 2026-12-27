use super::Result;

fn skip_comment(source: &str) -> Option<&str> {
    if let Some(line) = source.strip_prefix("//") {
        return Some(line.split_once('\n').map_or("", |(_, tail)| tail));
    }
    let mut cur = source.strip_prefix("/*")?;
    let mut depth = 1usize;
    while let Some(i) = cur.find(['/', '*']) {
        cur = cur.get(i..)?;
        if let Some(next) = cur.strip_prefix("*/") {
            depth -= 1;
            if depth == 0 {
                return Some(next);
            }
            cur = next;
        } else if let Some(next) = cur.strip_prefix("/*") {
            depth += 1;
            cur = next;
        } else {
            cur = cur.get(1..)?;
        }
    }
    Some("")
}

fn skip_raw_string(source: &str) -> Option<&str> {
    let suffix = ["br", "cr", "r"]
        .iter()
        .find_map(|p| source.strip_prefix(p))?;
    let rest = suffix.trim_start_matches('#');
    let body = rest.strip_prefix('"')?;
    let hashes = suffix.get(..suffix.len() - rest.len())?;
    Some(
        body.split_once(&format!("\"{hashes}"))
            .map_or("", |(_, tail)| tail),
    )
}

fn skip_string(source: &str) -> Option<&str> {
    let body = source
        .strip_prefix("b\"")
        .or_else(|| source.strip_prefix("c\""))
        .or_else(|| source.strip_prefix('"'))?;
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            break;
        }
        if c == '\\' {
            chars.next();
        }
    }
    Some(chars.as_str())
}

fn skip_char(source: &str) -> Option<&str> {
    let body = source
        .strip_prefix("b'")
        .or_else(|| source.strip_prefix('\''))?;
    let mut chars = body.chars();
    match chars.next()? {
        '\\' => match chars.next()? {
            'x' => {
                let _ = (chars.next()?, chars.next()?);
            }
            'u' => {
                if chars.next()? != '{' {
                    return None;
                }
                return chars.as_str().split_once('}')?.1.strip_prefix('\'');
            }
            _ => (),
        },
        '\'' | '\n' | '\r' => return None,
        _ => (),
    }
    chars.as_str().strip_prefix('\'')
}

fn is_rust_pattern_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'
            ..='\u{000D}'
                | '\u{0020}'
                | '\u{0085}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
    )
}

fn skip_ws_and_comments(mut rest: &str) -> &str {
    loop {
        rest = rest.trim_start_matches(is_rust_pattern_whitespace);
        let Some(after) = skip_comment(rest) else {
            return rest;
        };
        rest = after;
    }
}

fn is_ident_char(c: char) -> bool {
    !is_rust_pattern_whitespace(c) && (c.is_ascii_alphanumeric() || c == '_' || !c.is_ascii())
}

fn skip_non_code(rest: &str) -> Option<&str> {
    skip_comment(rest)
        .or_else(|| skip_raw_string(rest))
        .or_else(|| skip_string(rest))
        .or_else(|| skip_char(rest))
}

fn scan_attr_allows(after_hash: &str) -> Option<(usize, &str)> {
    let mut rest = skip_ws_and_comments(after_hash);
    if let Some(after_bang) = rest.strip_prefix('!') {
        rest = skip_ws_and_comments(after_bang);
    }
    rest = rest.strip_prefix('[')?;
    let (mut depth, mut allows) = (1usize, 0usize);
    while let Some(first) = rest.chars().next() {
        if let Some(next) = skip_non_code(rest) {
            rest = next;
        } else if let Some(next) = rest.strip_prefix('[') {
            depth += 1;
            rest = next;
        } else if let Some(next) = rest.strip_prefix(']') {
            depth -= 1;
            rest = next;
            if depth == 0 {
                return Some((allows, rest));
            }
        } else if let Some(ident_start) = rest
            .strip_prefix("r#")
            .or_else(|| is_ident_char(first).then_some(rest))
        {
            let tail = ident_start.trim_start_matches(is_ident_char);
            if ident_start.strip_suffix(tail) == Some("allow")
                && skip_ws_and_comments(tail).starts_with('(')
            {
                allows += 1;
            }
            rest = tail;
        } else {
            rest = rest.get(first.len_utf8()..).unwrap_or("");
        }
    }
    Some((allows, rest))
}

pub(in crate::shell) fn count_rust_allow_attrs(source: &str) -> Result<i64> {
    let mut rest = source.strip_prefix('\u{feff}').unwrap_or(source);
    if let Some(shebang) = rest.strip_prefix("#!")
        && !skip_ws_and_comments(shebang).starts_with('[')
    {
        rest = shebang.split_once('\n').map_or("", |(_, tail)| tail);
    }
    let mut count = 0usize;
    while let Some(first) = rest.chars().next() {
        if let Some(next) = skip_non_code(rest) {
            rest = next;
        } else if let Some(after_hash) = rest.strip_prefix('#') {
            if let Some((found, after_attr)) = scan_attr_allows(after_hash) {
                count += found;
                rest = after_attr;
            } else {
                rest = after_hash;
            }
        } else {
            rest = rest.get(first.len_utf8()..).unwrap_or("");
        }
    }
    Ok(i64::try_from(count)?)
}
