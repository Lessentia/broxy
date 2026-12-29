//! Delimiter, quote, and multi-line context checks for conservative mixed-JSON isolation.

use super::JsonFrame;

pub(super) struct BalancedFrame {
    pub(super) end: usize,
    // A bracket inside a string can start a different candidate extending
    // beyond this frame. Only structural openers inherit its inspection.
    pub(super) recheck_from: usize,
}

/// Finds the first balanced object or array starting at byte zero.
/// Rejects unclosed strings, mismatched delimiters (`{]` / `[}`), and unclosed containers.
pub(super) fn strict_balanced_json_end(tail: &str) -> Option<BalancedFrame> {
    let bytes = tail.as_bytes();
    let first = *bytes.first()?;
    let mut stack = vec![match first {
        b'{' => b'}',
        b'[' => b']',
        _ => return None,
    }];
    let mut in_string = false;
    let mut escaped = false;
    let mut recheck_from = tail.len();
    for (i, &b) in bytes.iter().enumerate().skip(1) {
        if in_string {
            if matches!(b, b'{' | b'[') {
                recheck_from = recheck_from.min(i);
            }
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' => {
                if stack.pop() != Some(b) {
                    return None;
                }
                if stack.is_empty() {
                    let end = i + 1;
                    return Some(BalancedFrame {
                        end,
                        recheck_from: recheck_from.min(end),
                    });
                }
            }
            _ => {}
        }
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_non_ident_before(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || bytes.get(pos - 1).is_some_and(|&p| !is_ident_byte(p))
}

pub(super) fn has_f_prefix_before(bytes: &[u8], quote_at: usize) -> bool {
    let Some(&p1) = quote_at.checked_sub(1).and_then(|i| bytes.get(i)) else {
        return false;
    };
    let c1 = p1.to_ascii_lowercase();
    if matches!(c1, b'f' | b't') && has_non_ident_before(bytes, quote_at - 1) {
        return true;
    }
    let Some(&p0) = quote_at.checked_sub(2).and_then(|i| bytes.get(i)) else {
        return false;
    };
    let c0 = p0.to_ascii_lowercase();
    matches!((c0, c1), (b'f' | b't', b'r') | (b'r', b'f' | b't'))
        && has_non_ident_before(bytes, quote_at - 2)
}

pub(super) fn has_raw_prefix_before(bytes: &[u8], quote_at: usize) -> bool {
    let Some(&p1) = quote_at.checked_sub(1).and_then(|i| bytes.get(i)) else {
        return false;
    };
    let c1 = p1.to_ascii_lowercase();
    if c1 == b'r' && has_non_ident_before(bytes, quote_at - 1) {
        return true;
    }
    let Some(&p0) = quote_at.checked_sub(2).and_then(|i| bytes.get(i)) else {
        return false;
    };
    let c0 = p0.to_ascii_lowercase();
    matches!(
        (c0, c1),
        (b'b' | b'c' | b'f' | b't', b'r') | (b'r', b'b' | b'f' | b't')
    ) && has_non_ident_before(bytes, quote_at - 2)
}

fn has_python_quote_prefix_before(bytes: &[u8], quote_at: usize) -> bool {
    let Some(&p1) = quote_at.checked_sub(1).and_then(|i| bytes.get(i)) else {
        return false;
    };
    let c1 = p1.to_ascii_lowercase();
    if matches!(c1, b'r' | b'f' | b'b' | b'u' | b't') && has_non_ident_before(bytes, quote_at - 1) {
        return true;
    }
    let Some(&p0) = quote_at.checked_sub(2).and_then(|i| bytes.get(i)) else {
        return false;
    };
    let c0 = p0.to_ascii_lowercase();
    matches!(
        (c0, c1),
        (b'r', b'f' | b'b' | b't') | (b'f' | b'b' | b't', b'r')
    ) && has_non_ident_before(bytes, quote_at - 2)
}

pub(super) fn rust_raw_string_opener(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    if bytes.get(at) != Some(&b'r') {
        return None;
    }
    let prev_ok = has_non_ident_before(bytes, at)
        || (at >= 1
            && bytes.get(at - 1).is_some_and(|&p| matches!(p, b'b' | b'c'))
            && has_non_ident_before(bytes, at - 1));
    if !prev_ok {
        return None;
    }
    let mut cursor = at + 1;
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    if hashes > 0 && bytes.get(cursor) == Some(&b'"') {
        Some((hashes, cursor + 1))
    } else {
        None
    }
}

pub(super) fn is_single_quote_opener(bytes: &[u8], at: usize) -> bool {
    if has_python_quote_prefix_before(bytes, at) {
        return true;
    }
    // Operators and punctuation can all precede a string. Exclude only
    // apostrophes inside words, e.g. "don't", in ordinary log messages.
    let previous = at.checked_sub(1).and_then(|i| bytes.get(i));
    let next = bytes.get(at.saturating_add(1));
    !matches!((previous, next), (Some(a), Some(b)) if a.is_ascii_alphabetic() && b.is_ascii_alphabetic())
}

/// Returns true if a non-JSON prefix looks like a bare JSON object property (`"key":`).
pub(super) fn is_json_member_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    if !trimmed.starts_with('"') {
        return false;
    }
    trimmed.ends_with(':')
        || trimmed
            .split('"')
            .skip(1)
            .any(|tail| tail.trim_start().starts_with(':'))
}

/// Checks whether a kept block leaves a JSON-like opener, raw string, triple quote, or PEM open.
pub(super) fn has_open_multiline_context(block: &str) -> bool {
    let mut rest = block;
    let mut quotes = super::quotes::MultilineQuoteState::default();
    let mut pem_depth = 0usize;
    while !rest.is_empty() {
        match super::json_frame(rest, false) {
            Ok(JsonFrame::Text) => {
                if has_unclosed_json_like_opener(rest) || !advance_pem_depth(rest, &mut pem_depth) {
                    return true;
                }
                quotes.advance(rest);
                break;
            }
            Ok(JsonFrame::Pending(_)) | Err(_) => return true,
            Ok(JsonFrame::Complete(span)) => {
                let (Some(prefix), Some(json)) = (rest.get(..span.start), rest.get(span.clone()))
                else {
                    return true;
                };
                if has_unclosed_json_like_opener(prefix)
                    || !advance_pem_depth(prefix, &mut pem_depth)
                {
                    return true;
                }
                quotes.advance(prefix);
                quotes.advance_container(json);
                rest = rest.get(span.end..).unwrap_or("");
            }
        }
    }
    pem_depth != 0 || quotes.is_open()
}

fn advance_pem_depth(text: &str, depth: &mut usize) -> bool {
    for line in text.lines() {
        if line.contains("-----BEGIN ") {
            *depth = depth.saturating_add(1);
        }
        if line.contains("-----END ") {
            if *depth == 0 {
                return false;
            }
            *depth -= 1;
        }
    }
    true
}

fn has_unclosed_json_like_opener(text: &str) -> bool {
    for (start, _) in text.match_indices(['{', '[']) {
        let Some(tail) = text.get(start..) else {
            break;
        };
        let trimmed = tail.get(1..).unwrap_or("").trim_start();
        let looks_json = (tail.starts_with('{') && trimmed.starts_with('"'))
            || (tail.starts_with('[') && trimmed.starts_with('{'));
        if looks_json && strict_balanced_json_end(tail).is_none() {
            return true;
        }
    }
    false
}

pub(super) fn has_unbalanced_pem(text: &str) -> bool {
    let mut depth = 0usize;
    !advance_pem_depth(text, &mut depth) || depth != 0
}

/// Checks whether a line immediately following an omitted line has stray closers or unclosed quotes.
pub(super) fn has_stray_closing_syntax(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with(['}', ']', ',', '`'])
        || trimmed.starts_with("\"#")
        || trimmed.starts_with("\"\"\"")
        || trimmed.starts_with("'''")
    {
        return true;
    }
    if trimmed.contains("-----END ") && !trimmed.contains("-----BEGIN ") {
        return true;
    }
    if is_json_member_prefix(trimmed) {
        return true;
    }
    let mut depth_brace = 0usize;
    let mut depth_bracket = 0usize;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut escaped = false;
    for b in trimmed.bytes() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_backtick {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'`' {
                in_backtick = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'`' => in_backtick = true,
            b'{' => depth_brace += 1,
            b'[' => depth_bracket += 1,
            b'}' => {
                if depth_brace == 0 {
                    return true;
                }
                depth_brace -= 1;
            }
            b']' => {
                if depth_bracket == 0 {
                    return true;
                }
                depth_bracket -= 1;
            }
            _ => {}
        }
    }
    in_double || in_backtick
}
