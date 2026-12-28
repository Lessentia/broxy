//! A single labeled decimal field may advance by one. Keep all other bytes invariant.

use super::super::telemetry_parse::parse_seq_token;
use super::{FoldedLine, TelemetryEmission, TelemetryRow, parse_telemetry_row};

fn counter_parts(raw: &str) -> Option<(&str, &str, &str)> {
    let start = raw.find(|c: char| c.is_ascii_digit())?;
    let (prefix, rest) = raw.split_at_checked(start)?;
    let before = prefix
        .strip_suffix('=')
        .or_else(|| prefix.strip_suffix(' '))?;
    let (_, label) = before.rsplit_once(' ')?;
    if !matches!(
        label,
        "record"
            | "item"
            | "row"
            | "chunk"
            | "batch"
            | "step"
            | "entry"
            | "iter"
            | "seq"
            | "idx"
            | "page"
            | "task"
            | "job"
            | "event"
            | "msg"
    ) {
        return None;
    }
    let end = rest.find(char::is_whitespace)?;
    let (digits, suffix) = rest.split_at_checked(end)?;
    if suffix.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((prefix, digits, suffix))
}

pub(super) fn fold_counter(rows: &[&str], first: &TelemetryRow) -> Option<TelemetryEmission> {
    if first.scrubbed || first.seq.is_some() || first.timestamp.is_some() {
        return None;
    }
    let start = first.row_idx;
    // Three distinct rows are required. Reject short cycles before parsing a second time.
    let raw = rows.get(start)?;
    if rows.get(start + 2)? == raw {
        return None;
    }
    let (prefix, initial, suffix) = counter_parts(raw)?;
    let (mut value, width) = parse_seq_token(initial)?;
    let mut end = start + 1;
    while let Some(&raw) = rows.get(end) {
        let Some(rest) = raw
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
        else {
            break;
        };
        let Some((next, len)) = parse_seq_token(rest) else {
            break;
        };
        if value.checked_add(1) != Some(next)
            || (len != width && rest.starts_with('0'))
            || len < width
        {
            break;
        }
        if !parse_telemetry_row(end, raw).is_some_and(|row| !row.scrubbed) {
            break;
        }
        value = next;
        end += 1;
    }
    let count = end - start;
    if count < 3 {
        return None;
    }
    let line = start + 1;
    let text = format!("L{line}..{end} [x{count} ~] {prefix}{initial}..{value:0width$}{suffix}");
    Some(TelemetryEmission {
        consumed: count,
        folded_lines: count,
        folded_spans: 1,
        items: vec![FoldedLine::Folded {
            text,
            scrubbed: false,
        }],
    })
}
