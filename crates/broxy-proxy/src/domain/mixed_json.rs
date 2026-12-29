//! Pure JSON framing and conservative single-line isolation for mixed local transcripts.
//!
//! Pure malformed JSON documents, multi-line broken JSON, JSONL payloads, PEM spans,
//! and unclear container/string boundaries always fail closed.

use std::ops::Range;

use serde_json::value::RawValue;

use super::json_node::JsonNode;

mod frame;
mod quotes;
mod records;
mod scan;
use frame::damaged_prefix;
pub use frame::{JsonFrame, json_frame};
pub use quotes::MultilineQuoteState;
pub(crate) use records::plan;

/// Fixed, non-leaking replacement emitted in place of an isolated malformed private JSON line.
pub const OMITTED_MALFORMED_JSON_LINE: &str = "[broxy: omitted malformed private JSON line]";

/// One segment of a mixed local transcript after safe line-level isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MixedSegment {
    Kept(Range<usize>),
    Omitted { line_ending: &'static str },
}

/// Verified isolation plan for a mixed local transcript containing self-contained malformed JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixedIsolationPlan {
    pub segments: Vec<MixedSegment>,
    pub omitted_lines: usize,
}

/// Plans conservative line-level isolation for a mixed local transcript that failed strict JSON
/// redaction. Returns `None` whenever boundaries are ambiguous or the input is a pure document.
#[must_use]
pub fn plan_mixed_isolation(text: &str) -> Option<MixedIsolationPlan> {
    plan(text, &|_| false)
}

/// Returns true iff a single line (without line terminator) fails strict JSON checks on its own.
#[must_use]
pub fn line_has_json_error(body: &str) -> bool {
    line_has_json_error_depth(body, 0, &|_| false)
}

pub(super) fn line_has_json_error_depth(
    body: &str,
    depth: u8,
    private_key: &dyn Fn(&str) -> bool,
) -> bool {
    let mut rest = body;
    while !rest.is_empty() {
        match json_frame(rest, true) {
            Ok(JsonFrame::Text) => return false,
            Ok(JsonFrame::Pending(_)) | Err(_) => return true,
            Ok(JsonFrame::Complete(span)) => {
                if depth >= 4 {
                    return true;
                }
                let Some(doc) = rest.get(span.clone()) else {
                    return true;
                };
                let Ok(node) = super::guard_json::parse(doc.as_bytes()) else {
                    return true;
                };
                if node_has_nested_json_error(&node, depth + 1, private_key) {
                    return true;
                }
                rest = rest.get(span.end..).unwrap_or("");
            }
        }
    }
    false
}

fn node_has_nested_json_error(
    node: &JsonNode,
    depth: u8,
    private_key: &dyn Fn(&str) -> bool,
) -> bool {
    match node {
        JsonNode::Array(items) => items
            .iter()
            .any(|item| node_has_nested_json_error(item, depth, private_key)),
        JsonNode::Object(map) => map.iter().any(|(key, val)| {
            (super::json_walk::needs_key_scan(key) && private_key(key))
                || node_has_nested_json_error(val, depth, private_key)
        }),
        JsonNode::String(text) if text.contains(['{', '[']) => {
            line_has_json_error_depth(text, depth, private_key)
        }
        JsonNode::String(_) | JsonNode::Null | JsonNode::Bool(_) | JsonNode::Number(_) => false,
    }
}

/// Returns true iff `body` is a provably self-contained single-line problem line with closed
/// JSON containers, balanced delimiters/quotes, and no multi-line opener/closer or PEM markers.
#[must_use]
pub fn is_self_contained_problem_line(body: &str) -> bool {
    line_has_json_error(body) && has_closed_boundaries(body)
}

pub(super) fn has_closed_boundaries(body: &str) -> bool {
    if body.is_empty()
        || body.contains(['\n', '\r', '\0'])
        || body.contains("-----BEGIN")
        || body.contains("-----END")
        || body.contains("{{ref:")
    {
        return false;
    }

    let mut tracker = quotes::GapTracker::default();
    let mut gap_start = 0usize;
    let mut search_from = 0usize;
    let mut saw_container = false;

    while search_from < body.len() {
        let Some(rel) = body[search_from..].find(['{', '[']) else {
            break;
        };
        let start = search_from + rel;
        let tail = &body[start..];
        let mut items = serde_json::Deserializer::from_str(tail).into_iter::<&RawValue>();
        let len = match items.next() {
            Some(Ok(raw)) => raw.get().len(),
            Some(Err(e)) => {
                let fragment = damaged_prefix(tail, &e);
                let Some(inner) = tail.get(1..) else {
                    return false;
                };
                let trimmed = inner.trim_start();
                let looks_json = e.is_eof()
                    || (tail.starts_with('{')
                        && (trimmed.starts_with('"') || fragment.contains(':')))
                    || (tail.starts_with('[') && trimmed.starts_with('{'));
                if !looks_json {
                    search_from = start + 1;
                    continue;
                }
                let Some(frame) = scan::strict_balanced_json_end(tail) else {
                    return false;
                };
                // Delimiter balance alone cannot rule out a source-language
                // literal started inside a malformed JSON value.
                let mut quotes = MultilineQuoteState::default();
                quotes.advance(&tail[..frame.end]);
                if quotes.is_open() {
                    return false;
                }
                frame.end
            }
            None => break,
        };
        let prefix = &body[..start];
        let end = start + len;
        if scan::is_json_member_prefix(prefix)
            || (prefix.trim().is_empty() && body[end..].trim() == ",")
        {
            return false;
        }
        let (Some(gap), Some(container)) = (body.get(gap_start..start), body.get(start..end))
        else {
            return false;
        };
        if !tracker.advance_gap(gap) || tracker.container_may_close_literal(container) {
            return false;
        }
        saw_container = true;
        gap_start = end;
        search_from = end;
    }
    let Some(trailing_gap) = body.get(gap_start..) else {
        return false;
    };
    saw_container && tracker.advance_gap(trailing_gap) && tracker.is_balanced()
}

/// Returns true when a kept block leaves a JSON container or multi-line string open at its end.
#[must_use]
pub fn block_ends_with_open_context(block: &str) -> bool {
    scan::has_open_multiline_context(block)
}

/// Returns true when a line immediately following an omitted line looks like a closing fragment.
#[must_use]
pub fn line_starts_with_closing_fragment(line: &str) -> bool {
    scan::has_stray_closing_syntax(line.trim())
}

/// Returns true when a complete physical line is ordinary non-JSON text (not empty,
/// not a standalone JSON value such as a boolean/number/null/string/container, and not
/// a bare JSON member or comma-terminated element fragment).
#[must_use]
pub fn is_non_json_text_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with('[') {
        return records::tagged_text(trimmed);
    }
    if trimmed.is_empty()
        || trimmed.starts_with(['{', '}', ']', ','])
        || scan::is_json_member_prefix(trimmed)
    {
        return false;
    }
    let candidate = trimmed.strip_suffix(',').map_or(trimmed, str::trim_end);
    !matches!(candidate, "" | "NaN" | "Infinity" | "-Infinity") && !is_only_json_values(candidate)
}

fn is_only_json_values(text: &str) -> bool {
    let mut iter = serde_json::Deserializer::from_str(text).into_iter::<&RawValue>();
    let mut count = 0usize;
    for item in &mut iter {
        if item.is_err() {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// Splits a line slice into body (without line terminator) and exact line ending.
#[must_use]
pub fn split_line_ending(line: &str) -> (&str, &'static str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}
