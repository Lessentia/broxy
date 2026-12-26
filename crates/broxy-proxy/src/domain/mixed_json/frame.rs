//! Pure JSON framing and private-field detection for embedded documents.

use std::ops::Range;

use serde_json::value::RawValue;

use super::frame_index::{FrameIndex, private_part_open_quote};
use crate::domain::error::ProxyError;

/// Direct scan byte budget before lazily building the O(N) [`FrameIndex`].
const DIRECT_SCAN_BUDGET: usize = 256;

/// The first embedded JSON value need not share its boundaries with a log line or read.
pub enum JsonFrame {
    Text,
    Pending(usize),
    Complete(Range<usize>),
}

/// Return a complete document, wait for a later read, or pass through ordinary text.
/// An unfinished credential field must never be downgraded to unstructured log text.
pub fn json_frame(text: &str, eof: bool) -> Result<JsonFrame, ProxyError> {
    let mut resume = 0usize;
    let mut direct_scanned = 0usize;
    let mut index: Option<FrameIndex> = None;

    for (start, _) in text.match_indices(['{', '[']) {
        if start < resume {
            continue;
        }
        let Some(tail) = text.get(start..) else {
            break;
        };
        if let Some((err_offset, is_array)) = fast_invalid_prefix(tail) {
            if is_array
                && inspect_array_or_object(
                    text,
                    start,
                    eof,
                    &mut direct_scanned,
                    &mut index,
                )?
            {
                return Ok(JsonFrame::Pending(start));
            }
            resume = start + err_offset;
            continue;
        }
        let mut items = serde_json::Deserializer::from_str(tail).into_iter::<&RawValue>();
        match items.next() {
            Some(Ok(raw)) => return Ok(JsonFrame::Complete(start..start + raw.get().len())),
            Some(Err(e)) if !eof && e.is_eof() => return Ok(JsonFrame::Pending(start)),
            Some(Err(e)) => {
                let fragment = damaged_prefix(tail, &e);
                let trimmed = tail.get(1..).unwrap_or("").trim_start();
                // The first array element says nothing about the roles of later
                // elements. Inspect to its matching bracket even for a bad scalar.
                let looks_json = tail.starts_with('[')
                    || (trimmed.starts_with('"') && fragment.contains(':'));
                if looks_json {
                    if inspect_array_or_object(
                        text,
                        start,
                        eof,
                        &mut direct_scanned,
                        &mut index,
                    )? {
                        return Ok(JsonFrame::Pending(start));
                    }
                } else if fragment.contains(':') && private_fragment(fragment) {
                    return Err(ProxyError::InvalidHttp(
                        "broken JSON with a private field".into(),
                    ));
                }
                resume = start + fragment.len().saturating_sub(1);
            }
            None => break,
        }
    }
    Ok(JsonFrame::Text)
}

/// Checks a damaged JSON-like array or object to its matching bracket (or EOF).
/// Returns `Ok(true)` when `JsonFrame::Pending(start)` must be returned, `Ok(false)` to continue,
/// or `Err` when a private field is exposed inside the damaged container.
fn inspect_array_or_object(
    text: &str,
    start: usize,
    eof: bool,
    direct_scanned: &mut usize,
    index: &mut Option<FrameIndex>,
) -> Result<bool, ProxyError> {
    let tail = text.get(start..).unwrap_or("");
    let balanced_len = if let Some(idx) = index.as_ref() {
        idx.balanced_end(text, start)
    } else if *direct_scanned >= DIRECT_SCAN_BUDGET {
        let built = FrameIndex::new(text);
        let len = built.balanced_end(text, start);
        *index = Some(built);
        len
    } else {
        let (len, scanned) = super::scan::strict_balanced_json_end_counted(tail);
        *direct_scanned = direct_scanned.saturating_add(scanned);
        len
    };
    let end = match balanced_len {
        Some(len) => start.saturating_add(len).min(text.len()),
        None if !eof => return Ok(true),
        None => text.len(),
    };
    let has_private = if let Some(idx) = index.as_ref() {
        idx.has_private_fragment(text, start, end)
    } else {
        let inspect = text.get(start..end).unwrap_or(tail);
        inspect.contains(':') && private_fragment(inspect)
    };
    if has_private {
        return Err(ProxyError::InvalidHttp(
            "broken JSON with a private field".into(),
        ));
    }
    Ok(false)
}

/// Rejects ASCII prefixes right after `{` or `[` that RFC 8259 can never accept, avoiding
/// `serde_json::Error` heap allocation on ordinary log tags like `[INFO]` or `{ok}`.
fn fast_invalid_prefix(tail: &str) -> Option<(usize, bool)> {
    let bytes = tail.as_bytes();
    let first = *bytes.first()?;
    let mut pos = 1usize;
    while let Some(&b) = bytes.get(pos) {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            pos += 1;
            continue;
        }
        if !b.is_ascii() {
            return None;
        }
        let valid_start = match first {
            b'{' => matches!(b, b'}' | b'"'),
            b'[' => matches!(
                b,
                b']' | b'{' | b'[' | b'"' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n'
            ),
            _ => return None,
        };
        return (!valid_start).then_some((pos, first == b'['));
    }
    None
}

/// A syntax error ends this candidate. Don't reparse the same invalid nested arrays
/// from every opening bracket. The error byte itself can start the next record.
pub(super) fn damaged_prefix<'a>(text: &'a str, problem: &serde_json::Error) -> &'a str {
    if problem.is_eof() {
        return text;
    }
    let prior: usize = text
        .split_inclusive('\n')
        .take(problem.line().saturating_sub(1))
        .map(str::len)
        .sum();
    let end = text.floor_char_boundary(prior.saturating_add(problem.column()));
    text.get(..end).unwrap_or(text)
}

fn private_fragment(text: &str) -> bool {
    text.split(':')
        .any(|part| private_part_open_quote(part).is_some())
}
