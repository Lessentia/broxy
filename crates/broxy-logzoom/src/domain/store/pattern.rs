//! Plain-buffer search, line-start indexing, and safe regex pattern error formatting.

use super::pattern_error;
use regex_automata::meta::Regex;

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
    first: usize,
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
        pending
            .replace((line, last))
            .is_none_or(|(a, b)| visit(a, b))
    };
    if !pattern.is_empty() && !pattern.bytes().any(|b| b"\n\r\\.+*?()|[]{}^$".contains(&b)) {
        let Some(&offset) = line_starts.get(first - 1) else {
            return Ok(());
        };
        let suffix = cleaned
            .get(offset..)
            .ok_or(LogZoomError::InvalidSliceFormat)?;
        for (relative, text) in suffix.match_indices(pattern) {
            let at = offset + relative;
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
