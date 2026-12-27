//! Lossless compaction of decorative ASCII banners, horizontal rulers, and progress padding
//! for `ReportMode::Agent` presentation.

use std::borrow::Cow;

use serde_json::value::RawValue;

/// Compacts purely decorative ASCII framing and progress-column padding on non-indented,
/// non-JSON, non-quoted lines without altering diagnostic content or line counts.
pub(super) fn compact_decorative_line(line: &str) -> Cow<'_, str> {
    if line.starts_with([' ', '\t']) {
        return Cow::Borrowed(line);
    }
    let (body, eol) = split_eol(line);
    if body.is_empty()
        || body.contains("{{ref:")
        || body.contains(['"', '\'', '`', '\r'])
        || is_json_line(body)
    {
        return Cow::Borrowed(line);
    }
    if let Some(compacted) = compact_banner(body, eol)
        .or_else(|| compact_ruler(body, eol))
        .or_else(|| compact_progress_padding(body, eol))
    {
        return Cow::Owned(compacted);
    }
    Cow::Borrowed(line)
}

fn split_eol(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

fn is_json_line(body: &str) -> bool {
    body.starts_with(['{', '[']) && serde_json::from_str::<&RawValue>(body).is_ok()
}

fn compact_banner(body: &str, eol: &str) -> Option<String> {
    let first = *body.as_bytes().first()?;
    if !matches!(first, b'=' | b'_' | b'-' | b'*') {
        return None;
    }
    let left = body.bytes().take_while(|&b| b == first).count();
    let right = body.bytes().rev().take_while(|&b| b == first).count();
    if left < 6 || right < 6 {
        return None;
    }
    let mid_end = body.len().checked_sub(right)?;
    let inner = body.get(left..mid_end)?.strip_prefix(' ')?.strip_suffix(' ')?;
    let title = inner.trim();
    if title.is_empty() || title.contains(['\r', '\n']) {
        return None;
    }
    let ch = char::from(first);
    Some(format!("{ch}{ch}{ch} {title} {ch}{ch}{ch}{eol}"))
}

fn compact_ruler(body: &str, eol: &str) -> Option<String> {
    let first = *body.as_bytes().first()?;
    if !matches!(first, b'=' | b'_' | b'-') || body.len() < 12 {
        return None;
    }
    if !body.bytes().all(|b| b == first) {
        return None;
    }
    let ch = char::from(first);
    Some(format!("{ch}{ch}{ch}{eol}"))
}

fn compact_progress_padding(body: &str, eol: &str) -> Option<String> {
    let without_suffix = body.strip_suffix("%]")?;
    let bracket_pos = without_suffix.rfind('[')?;
    let inner = without_suffix.get(bracket_pos + 1..)?;
    if !is_percent_inner(inner) {
        return None;
    }
    let before_bracket = body.get(..bracket_pos)?;
    let prefix = before_bracket.trim_end_matches(' ');
    let pad_spaces = before_bracket.len().checked_sub(prefix.len())?;
    if pad_spaces < 4 || prefix.is_empty() || prefix.contains(['{', '}', '\t', '\r', '\n']) {
        return None;
    }
    let pct_tag = body.get(bracket_pos..)?;
    Some(format!("{prefix} {pct_tag}{eol}"))
}

fn is_percent_inner(inner: &str) -> bool {
    let spaces = inner.bytes().take_while(|&b| b == b' ').count();
    let digits = inner.get(spaces..).unwrap_or("");
    spaces <= 3
        && (1..=3).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u8>().is_ok_and(|pct| pct <= 100)
}
