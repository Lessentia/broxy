//! Shared field-role classification and token predicates for JSON scoping and KV lexing.

mod vocabulary;
use vocabulary::{
    FOREIGN_REF_FIELDS, FOREIGN_REF_SUFFIXES, META_ID_FIELDS, PRIMARY_ID_FIELDS, PROSE_FIELDS,
    PROSE_SUFFIXES,
};

use super::super::super::super::window::LINE_CLIPPED_MARKER;

const MAX_FIELD_IDENT_BYTES: usize = 64;

pub(in super::super) const RECORD_HEADER_WORDS: &[&str] = &[
    "event", "proof", "record", "item", "tx", "req", "order", "job", "task", "case", "step",
];

/// Semantic role of a field name shared between JSON scoping and plain/KV matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum FieldRole {
    PrimaryId,
    MetaId,
    Neutral,
    NonIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum QuoteContinuation {
    StillOpen,
    ClosedAt(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UnquotedScan {
    pub(super) end: usize,
    pub(super) structured: bool,
    pub(super) unclosed_quote: Option<char>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanQuote {
    None,
    InQuote { quote: char, escaped: bool },
}

pub(in super::super) fn classify_field_role(raw_key: &str) -> FieldRole {
    let lower = raw_key.to_ascii_lowercase();
    if PRIMARY_ID_FIELDS.contains(&lower.as_str()) {
        return FieldRole::PrimaryId;
    }
    if META_ID_FIELDS.contains(&lower.as_str()) {
        return FieldRole::MetaId;
    }
    if is_foreign_ref_field_lower(&lower)
        || PROSE_FIELDS.contains(&lower.as_str())
        || PROSE_SUFFIXES.iter().any(|sfx| lower.ends_with(sfx))
    {
        return FieldRole::NonIdentity;
    }
    FieldRole::Neutral
}

pub(in super::super) fn is_foreign_ref_field(raw_key: &str) -> bool {
    is_foreign_ref_field_lower(&raw_key.to_ascii_lowercase())
}

fn is_foreign_ref_field_lower(lower: &str) -> bool {
    FOREIGN_REF_FIELDS.contains(&lower)
        || FOREIGN_REF_SUFFIXES.iter().any(|sfx| lower.ends_with(sfx))
}

pub(in super::super) fn is_continuation_id_field(raw_key: &str) -> bool {
    matches!(
        classify_field_role(raw_key),
        FieldRole::PrimaryId | FieldRole::MetaId
    )
}

pub(in super::super) fn visible_prefix(line: &str) -> &str {
    line.split(LINE_CLIPPED_MARKER).next().unwrap_or(line)
}

pub(in super::super) fn consume_open_quote(line: &str, quote: char) -> QuoteContinuation {
    let visible = visible_prefix(line);
    let mut escaped = false;
    for (pos, ch) in visible.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return QuoteContinuation::ClosedAt(pos + ch.len_utf8());
        }
    }
    QuoteContinuation::StillOpen
}

pub(in super::super) fn is_field_ident(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_FIELD_IDENT_BYTES
        && raw
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !raw.bytes().all(|b| b.is_ascii_digit())
}

pub(in super::super) fn looks_like_timestamp(text: &str) -> bool {
    let trimmed = text.trim_start_matches('[');
    let bytes = trimmed.as_bytes();
    bytes.len() >= 8
        && bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.get(1).is_some_and(u8::is_ascii_digit)
        && (bytes.get(2) == Some(&b':') || bytes.get(4) == Some(&b'-'))
}

pub(super) fn scan_quoted(line: &str, start: usize, quote: char) -> (String, usize, bool) {
    let Some(slice) = line.get(start..) else {
        return (String::new(), start, false);
    };
    let mut out = String::new();
    let mut escaped = false;
    for (pos, ch) in slice.char_indices().skip(1) {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return (out, start + pos + ch.len_utf8(), true);
        } else {
            out.push(ch);
        }
    }
    (out, line.len(), false)
}

pub(super) fn scan_unquoted_end(slice: &str, words: Option<FieldContext>) -> UnquotedScan {
    let structured = slice.starts_with(['{', '[', '(']);
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut paren = 0usize;
    let mut quote_state = ScanQuote::None;
    let mut prev_ch: Option<char> = None;

    for (pos, ch) in slice.char_indices() {
        if let ScanQuote::InQuote { quote, escaped } = quote_state {
            quote_state = advance_quote(ch, quote, escaped);
            prev_ch = Some(ch);
            continue;
        }
        let in_container = brace > 0 || bracket > 0 || paren > 0;
        if (in_container || words.is_some()) && starts_inner_quote(ch, prev_ch, in_container) {
            quote_state = ScanQuote::InQuote {
                quote: ch,
                escaped: false,
            };
            prev_ch = Some(ch);
            continue;
        }
        match ch {
            '{' => brace += 1,
            '[' => bracket += 1,
            '(' => paren += 1,
            '}' if brace > 0 => brace -= 1,
            ']' if bracket > 0 => bracket -= 1,
            ')' if paren > 0 => paren -= 1,
            _ if !in_container => {
                let stop = matches!(ch, ',' | ';' | '|' | '}' | ']' | ')')
                    || (ch.is_whitespace()
                        && words.is_none_or(|context| {
                            !prev_ch.is_some_and(char::is_whitespace)
                                && slice
                                    .get(pos..)
                                    .is_some_and(|rest| next_token_starts_field(rest, context))
                        }));
                if stop {
                    return UnquotedScan {
                        end: pos,
                        structured,
                        unclosed_quote: None,
                    };
                }
            }
            _ => {}
        }
        prev_ch = Some(ch);
    }
    let unclosed_quote = match quote_state {
        ScanQuote::None => None,
        ScanQuote::InQuote { quote, escaped: _ } => Some(quote),
    };
    UnquotedScan {
        end: slice.len(),
        structured,
        unclosed_quote,
    }
}

/// A plain record cannot claim fields from either side of an open JSON
/// boundary. Whole multiline JSON records are handled by the framing parser.
pub(in super::super) fn has_unbalanced_container(text: &str) -> bool {
    if !text.contains(['{', '[', '}', ']']) {
        return false;
    }
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut quote_state = ScanQuote::None;
    let mut prev_ch: Option<char> = None;

    for ch in text.chars() {
        if let ScanQuote::InQuote { quote, escaped } = quote_state {
            quote_state = advance_quote(ch, quote, escaped);
            prev_ch = Some(ch);
            continue;
        }
        if starts_inner_quote(ch, prev_ch, false) {
            quote_state = ScanQuote::InQuote {
                quote: ch,
                escaped: false,
            };
            prev_ch = Some(ch);
            continue;
        }
        match ch {
            '{' => brace += 1,
            '[' => bracket += 1,
            '}' => {
                let Some(next) = brace.checked_sub(1) else {
                    return true;
                };
                brace = next;
            }
            ']' => {
                let Some(next) = bracket.checked_sub(1) else {
                    return true;
                };
                bracket = next;
            }
            _ => {}
        }
        prev_ch = Some(ch);
    }
    brace != 0 || bracket != 0
}

fn advance_quote(ch: char, quote: char, escaped: bool) -> ScanQuote {
    if escaped {
        ScanQuote::InQuote {
            quote,
            escaped: false,
        }
    } else if ch == '\\' {
        ScanQuote::InQuote {
            quote,
            escaped: true,
        }
    } else if ch == quote {
        ScanQuote::None
    } else {
        ScanQuote::InQuote {
            quote,
            escaped: false,
        }
    }
}

fn starts_inner_quote(ch: char, prev: Option<char>, in_container: bool) -> bool {
    match ch {
        '"' => in_container || prev.is_none_or(|p| !p.is_alphanumeric()),
        '\'' => prev.is_none_or(|p| !p.is_alphanumeric()),
        _ => false,
    }
}

pub(super) fn ident_prefix_len(text: &str) -> usize {
    for (pos, ch) in text.char_indices() {
        if !(ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.')) {
            return pos;
        }
    }
    text.len()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FieldContext {
    Column,
    Prose,
    RecordHeader,
}

impl FieldContext {
    pub(super) fn after_key(key: &str) -> Self {
        match classify_field_role(key) {
            FieldRole::NonIdentity => Self::Prose,
            FieldRole::PrimaryId | FieldRole::MetaId | FieldRole::Neutral => Self::Column,
        }
    }

    // A padded label starts a row or follows a column. Identity claims
    // always delimit records, even after free text or an empty value.
    pub(super) fn padded_colon(self, key: &str, tail: &str) -> bool {
        tail.starts_with([' ', '\t'])
            && tail
                .trim_start_matches([' ', '\t'])
                .strip_prefix(':')
                .is_some_and(|s| s.starts_with([' ', '\t']))
            && (self == Self::Column || is_continuation_id_field(key))
    }
}

pub(super) fn next_token_starts_field(rest: &str, context: FieldContext) -> bool {
    let trimmed = rest.trim_start();
    let token = trimmed.split_whitespace().next().unwrap_or("");
    if let Some((lhs, rhs)) = token.split_once('=') {
        return is_field_ident(lhs) && !rhs.is_empty();
    }
    if let Some(lhs) = token.strip_suffix(':') {
        return is_field_ident(lhs);
    }
    if let Some((lhs, rhs)) = token.split_once(':') {
        return is_field_ident(lhs) && !rhs.is_empty() && !rhs.starts_with(['/', ':']);
    }
    is_field_ident(token)
        && trimmed.get(token.len()..).is_some_and(|tail| {
            tail.trim_start().starts_with('=') || context.padded_colon(token, tail)
        })
}
