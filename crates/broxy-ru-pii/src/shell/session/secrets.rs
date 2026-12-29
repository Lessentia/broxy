//! Contextual credentials. Only source byte offsets leave this scanner.
mod fold;
mod labels;
mod nearby;

use crate::domain::homoglyph::strip_invisibles;
use broxy_vault::iter_handles;
use labels::{context, label};
use nearby::{high_entropy, uuid};
use std::collections::HashSet;
use std::ops::Range;
use zeroize::Zeroize;

enum Label {
    Verification,
    CardDigits4To6,
    Credential,
    Authentication,
}

/// Ordered, non-overlapping byte ranges for irreversible Gate 1 masking.
#[must_use]
pub fn ranges(text: &str) -> Vec<Range<usize>> {
    if text.len() < 7 {
        return Vec::new();
    }
    if !fold::contains_invisible(text) {
        return scan(text);
    }
    let mut view = strip_invisibles(text);
    let mut hits = Vec::new();
    for r in scan(&view.text) {
        if let Some((start, end)) = view.map_span(r.start, r.end) {
            hits.push(start..end);
        }
    }
    view.text.zeroize();
    hits
}

fn scan(text: &str) -> Vec<Range<usize>> {
    if text.len() < 7 {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut repeats = HashSet::new();
    // Filter each value here. The context window determines where a label
    // can start after clipping or removing invisible characters.
    for (span, value) in words(text) {
        if text.as_bytes().get(span.end) == Some(&b'(') || !could_accept_any(value) {
            continue;
        }
        let Some(prefix) = text.get(..span.start) else {
            continue;
        };
        let Some(kind) = context(prefix).or_else(|| nearby::label(prefix, value)) else {
            continue;
        };
        if !accepts(kind, value) {
            continue;
        }
        if value.len() >= 8 {
            repeats.insert(value);
        } else {
            hits.push(span);
        }
    }
    // Close exact token repeats in either direction. Never extend a short
    // payment code to coincidentally equal years, ports or article numbers.
    if !repeats.is_empty() {
        for (span, value) in words(text) {
            if repeats.contains(value) {
                hits.push(span);
            }
        }
        hits.sort_unstable_by_key(|r| r.start);
    }
    hits
}

fn could_accept_any(value: &str) -> bool {
    let len = value.len();
    if len < 8 {
        return (3..=6).contains(&len) && value.bytes().all(|b| b.is_ascii_digit());
    }
    !uuid(value) && (len >= 16 || accepts(Label::Credential, value))
}

fn accepts(kind: Label, value: &str) -> bool {
    let digits = value.bytes().all(|b| b.is_ascii_digit());
    match kind {
        Label::Verification => digits && (3..=4).contains(&value.len()),
        Label::CardDigits4To6 => digits && (4..=6).contains(&value.len()),
        Label::Authentication => !uuid(value) && high_entropy(value),
        Label::Credential => {
            let variable = value.strip_prefix('$').is_some_and(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
            });
            let lookup = ["process.env.", "config.", "os.environ.", "std.env."]
                .iter()
                .any(|prefix| value.starts_with(prefix));
            if variable || lookup || value.len() < 8 || uuid(value) || value.starts_with("//") {
                return false;
            }
            // A strong label outranks low entropy, even for repeated and hex keys.
            value.len() >= 12
                || value.bytes().any(|b| !b.is_ascii_alphabetic())
                || value.as_bytes().windows(2).all(|p| p.first() == p.last())
        }
    }
}

const fn is_candidate_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'-'
                | b'.'
                | b'+'
                | b'/'
                | b'~'
                | b'%'
                | b'!'
                | b'@'
                | b'$'
                | b'*'
                | b'^'
                | b'#'
        )
}

pub(super) fn field(key: &str, value: &str) -> bool {
    let raw = value.trim();
    label(key).is_some_and(|kind| opaque(raw) && accepts(kind, raw))
}

fn words(text: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    let bytes = text.as_bytes();
    let mut cursor = 0;
    let mut check_quote = false;
    let mut locks = iter_handles(text).peekable();
    std::iter::from_fn(move || {
        loop {
            if check_quote {
                check_quote = false;
                if cursor < bytes.len()
                    && let Some(raw) = quoted(text, cursor)
                {
                    let start = cursor;
                    let last = start + raw.len();
                    cursor = last + 1;
                    check_quote = true;
                    return Some((start..last, raw));
                }
            }
            while let Some(&b) = bytes.get(cursor) {
                if is_candidate_byte(b) {
                    break;
                }
                cursor += 1;
                if b == b'"' || b == b'\'' {
                    check_quote = true;
                    break;
                }
            }
            if check_quote {
                continue;
            }
            if cursor >= bytes.len() {
                return None;
            }
            let start = cursor;
            while bytes.get(cursor).is_some_and(|&b| is_candidate_byte(b)) {
                cursor += 1;
            }
            let end = cursor;
            if end - start < 3 {
                continue;
            }
            while locks.peek().is_some_and(|h| h.end <= start) {
                locks.next();
            }
            if locks.peek().is_some_and(|h| h.start < end) {
                continue;
            }
            if let Some(found) = finish_word(text, start, end) {
                return Some(found);
            }
        }
    })
}

fn finish_word(text: &str, start: usize, end: usize) -> Option<(Range<usize>, &str)> {
    let body = text.get(start..end)?.trim_end_matches('.');
    let bare = body.trim_end_matches('!');
    let body = if bare.bytes().all(|b| b.is_ascii_digit()) {
        bare
    } else {
        body
    };
    let mut last = start + body.len();
    // Keep Base64 padding, without absorbing the next assignment.
    if last == end {
        last += text
            .get(end..)?
            .bytes()
            .take(2)
            .take_while(|b| *b == b'=')
            .count();
    }
    let value = text.get(start..last)?;
    (value.len() >= 3).then_some((start..last, value))
}

pub(super) fn has_label(key: &str) -> bool {
    label(key).is_some()
}

fn opaque(value: &str) -> bool {
    !value.contains("://")
        && !value.contains(['{', '}', '"', '\'', '\\'])
        && value.bytes().all(|b| b.is_ascii_graphic())
}

fn quoted(text: &str, start: usize) -> Option<&str> {
    let prefix = text.get(..start)?;
    let &quote = prefix.as_bytes().last()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let raw = find_opaque_quoted(text.get(start..)?, quote)?;
    matches!(
        context(prefix),
        Some(Label::Credential | Label::Authentication)
    )
    .then_some(raw)
}

fn find_opaque_quoted(rest: &str, quote: u8) -> Option<&str> {
    let bytes = rest.as_bytes();
    let mut end = 0;
    while let Some(&b) = bytes.get(end) {
        if b == quote {
            let raw = rest.get(..end)?;
            return (raw.len() >= 8 && !raw.contains("://")).then_some(raw);
        }
        if !b.is_ascii_graphic() || matches!(b, b'{' | b'}' | b'"' | b'\'' | b'\\') {
            return None;
        }
        end += 1;
    }
    None
}
