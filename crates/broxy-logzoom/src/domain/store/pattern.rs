//! Plain-buffer search, line-start indexing, and safe regex pattern error formatting.

use regex_automata::meta::{BuildError, Regex};

use super::super::window::LineMap;
use super::LogZoomError;

pub(super) fn index_line_starts(text: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut offset = 0;
    for row in text.split_inclusive('\n') {
        starts.push(offset);
        offset += row.len();
    }
    starts
}

pub(super) fn search_plain(
    cleaned: &str,
    line_starts: &[usize],
    map: &LineMap,
    pattern: &str,
    mut visit: impl FnMut(usize, usize) -> bool,
) -> Result<(), LogZoomError> {
    let row = |at| line_starts.partition_point(|&s| s <= at);
    // Each start row consumes one hit. Later alternatives starting on the
    // same row can cross additional lines. Emit only after the row closes.
    let mut pending: Option<(usize, usize)> = None;
    let mut accept = |start: usize, end: usize| {
        let line = row(start);
        if line == 0 {
            return true;
        }
        let last = row(end.saturating_sub(1).max(start));
        if let Some((first, furthest)) = &mut pending
            && *first == line
        {
            *furthest = (*furthest).max(last);
            return true;
        }
        pending.replace((line, last)).is_none_or(|(a, b)| visit(a, b))
    };
    if !pattern.is_empty() && !pattern.bytes().any(|b| b"\n\r\\.+*?()|[]{}^$".contains(&b)) {
        for (at, text) in cleaned.match_indices(pattern) {
            if !accept(at, at + text.len()) {
                return Ok(());
            }
        }
    } else {
        let regex = Regex::new(pattern).map_err(|err| pattern_error(&err, pattern))?;
        // Post-filtering a greedy match across a gap also discards valid
        // hits inside it. A bounded span keeps whole-transcript anchors.
        let mut start = 0;
        for stop in map.segment_ends(line_starts.len()) {
            let end = line_starts.get(stop).copied().unwrap_or(cleaned.len());
            let input = regex_automata::Input::new(cleaned).span(start..end);
            for hit in regex.find_iter(input) {
                if hit.start() == end && end < cleaned.len() {
                    break;
                }
                if !accept(hit.start(), hit.end()) {
                    return Ok(());
                }
            }
            start = end;
        }
    }
    if let Some((first, last)) = pending {
        visit(first, last);
    }
    Ok(())
}

// regex-automata exposes the syntax error but does not re-export the enum needed to
// match its AST/HIR variants. Its formatter ends with the parser's own cause.
// Keep that cause and numeric marker coordinates only, never the annotated source.
pub(in super::super) fn pattern_error(error: &BuildError, pattern: &str) -> LogZoomError {
    let Some(syntax) = error.syntax_error() else {
        let message = match error.size_limit() {
            Some(limit) => format!("compiled regex exceeds the {limit}-byte limit"),
            None => "regex compilation failed".to_string(),
        };
        return LogZoomError::InvalidPattern(message);
    };
    if pattern.len() > 8192 {
        return LogZoomError::InvalidPattern(
            "regex syntax error in a long pattern; check smaller subexpressions".into(),
        );
    }
    let report = syntax.to_string();
    let Some((annotated, cause)) = report.rsplit_once("\nerror: ") else {
        return LogZoomError::InvalidPattern("invalid regex syntax".into());
    };
    let cause = if cause.len() <= 120 && !cause.contains(char::is_control) {
        cause
    } else {
        "invalid regex syntax"
    };
    let message = match marker_position(annotated, pattern) {
        Some((line, column)) => format!("{cause} at line {line}, column {column}"),
        None => cause.to_string(),
    };
    LogZoomError::InvalidPattern(message)
}

fn marker_position(annotated: &str, pattern: &str) -> Option<(usize, usize)> {
    let mut lines = annotated.lines();
    lines.next()?; // "regex parse error:"
    if !pattern.contains('\n') {
        lines.next()?; // the literal input, potentially containing carets itself
        let marker = lines.next()?.strip_prefix("    ")?;
        return Some((1, marker.find('^')? + 1));
    }
    lines.next()?; // divider before numbered input lines
    let mut numbered = lines.peekable();
    for (index, _) in pattern.lines().enumerate() {
        let (number, _) = numbered.next()?.split_once(": ")?;
        let marker = numbered.peek()?;
        if marker.trim_start().starts_with('^') {
            let padding = number.len() + 2;
            return Some((index + 1, marker.get(padding..)?.find('^')? + 1));
        }
    }
    None
}
