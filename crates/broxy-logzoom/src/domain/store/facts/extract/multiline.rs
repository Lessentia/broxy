//! String-aware brace framing and cached parsing for multiline JSON within contiguous rows.

use std::collections::VecDeque;

use super::super::super::super::window::LINE_CLIPPED_MARKER;
use super::super::{FactQuery, boundary, json};
use super::ExtractedField;

const MAX_MULTILINE_SPAN: usize = 64;

pub(super) struct MultilineMatch {
    pub(super) anchor: String,
    pub(super) fields: Vec<ExtractedField>,
    pub(super) ambiguous_identity: bool,
}

pub(super) enum FramedMatch {
    NotJson,
    Incomplete,
    NoMatch,
    Matched {
        start: usize,
        end: usize,
        match_id: usize,
    },
}

#[derive(Clone, Copy)]
enum CloseState {
    Uncomputed,
    NeverCloses,
    Closed { end: usize, eval: Option<RangeEval> },
}

#[derive(Clone, Copy)]
enum RangeEval {
    Incomplete,
    NoMatch,
    Matched(usize),
}

struct OpenerEntry {
    start: usize,
    close: CloseState,
}

/// Incremental single-pass framer that caches balance endpoints and parsed outcomes per opener.
pub(super) struct MultilineFramer {
    span: usize,
    prev_line: Option<usize>,
    openers: VecDeque<OpenerEntry>,
    matches: Vec<Option<MultilineMatch>>,
}

impl MultilineFramer {
    pub(super) fn new(radius: usize) -> Self {
        Self {
            span: radius.saturating_mul(2).clamp(radius, MAX_MULTILINE_SPAN),
            prev_line: None,
            openers: VecDeque::new(),
            matches: Vec::new(),
        }
    }

    pub(super) fn advance(&mut self, idx: usize, line_no: usize, text: &str) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            self.openers.clear();
            self.prev_line = None;
            return;
        }
        if self
            .prev_line
            .is_none_or(|prev| prev.saturating_add(1) != line_no)
        {
            self.openers.clear();
        }
        self.prev_line = Some(line_no);
        while self
            .openers
            .front()
            .is_some_and(|entry| idx.saturating_sub(entry.start) > self.span)
        {
            self.openers.pop_front();
        }
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            self.openers.push_back(OpenerEntry {
                start: idx,
                close: CloseState::Uncomputed,
            });
        }
    }

    pub(super) fn classify(
        &mut self,
        rows: &[(usize, &str)],
        idx: usize,
        query: &FactQuery,
    ) -> FramedMatch {
        let Some(&(_, hit_text)) = rows.get(idx) else {
            return FramedMatch::NotJson;
        };
        if !looks_like_multiline_json_row(hit_text.trim()) {
            return FramedMatch::NotJson;
        }
        let max_end = idx.saturating_add(self.span);
        loop {
            let Some(front) = self.openers.front_mut() else {
                return FramedMatch::Incomplete;
            };
            if matches!(front.close, CloseState::Uncomputed) {
                front.close = match compute_close(rows, front.start, self.span) {
                    Some(end) => CloseState::Closed { end, eval: None },
                    None => CloseState::NeverCloses,
                };
            }
            let (start_idx, end_idx, cached) = match front.close {
                CloseState::NeverCloses | CloseState::Uncomputed => {
                    return FramedMatch::Incomplete;
                }
                CloseState::Closed { end, eval } => (front.start, end, eval),
            };
            if end_idx < idx {
                self.openers.pop_front();
                continue;
            }
            if end_idx > max_end {
                return FramedMatch::Incomplete;
            }
            let outcome = match cached {
                Some(outcome) => outcome,
                None => {
                    let computed =
                        evaluate_range(rows, start_idx, end_idx, query, &mut self.matches);
                    if let Some(entry) = self.openers.front_mut() {
                        entry.close = CloseState::Closed {
                            end: end_idx,
                            eval: Some(computed),
                        };
                    }
                    computed
                }
            };
            return match outcome {
                RangeEval::Incomplete => FramedMatch::Incomplete,
                RangeEval::NoMatch => FramedMatch::NoMatch,
                RangeEval::Matched(match_id) => FramedMatch::Matched {
                    start: start_idx,
                    end: end_idx,
                    match_id,
                },
            };
        }
    }

    pub(super) fn into_matches(self) -> Vec<Option<MultilineMatch>> {
        self.matches
    }
}

#[derive(Default, PartialEq, Eq)]
enum JsonCursor {
    #[default]
    Structure,
    String,
    Escape,
    Invalid,
}

#[derive(Default)]
struct DelimBalance {
    braces: usize,
    brackets: usize,
    opened: bool,
    cursor: JsonCursor,
}

impl DelimBalance {
    fn feed_line(&mut self, text: &str) {
        for ch in text.chars() {
            match self.cursor {
                JsonCursor::Escape => {
                    self.cursor = JsonCursor::String;
                    continue;
                }
                JsonCursor::String => {
                    if ch == '\\' {
                        self.cursor = JsonCursor::Escape;
                    } else if ch == '"' {
                        self.cursor = JsonCursor::Structure;
                    }
                    continue;
                }
                JsonCursor::Invalid => return,
                JsonCursor::Structure => {}
            }
            match ch {
                '"' => self.cursor = JsonCursor::String,
                '{' => {
                    self.opened = true;
                    self.braces += 1;
                }
                '[' => {
                    self.opened = true;
                    self.brackets += 1;
                }
                '}' => {
                    if let Some(next) = self.braces.checked_sub(1) {
                        self.braces = next;
                    } else {
                        self.cursor = JsonCursor::Invalid;
                        return;
                    }
                }
                ']' => {
                    if let Some(next) = self.brackets.checked_sub(1) {
                        self.brackets = next;
                    } else {
                        self.cursor = JsonCursor::Invalid;
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    const fn is_closed(&self) -> bool {
        self.opened
            && matches!(self.cursor, JsonCursor::Structure)
            && self.braces == 0
            && self.brackets == 0
    }
}

fn looks_like_multiline_json_row(trimmed: &str) -> bool {
    // A severity tag begins with a bracket but cannot start a JSON array.
    if let Some(tag) = trimmed.split_whitespace().next()
        && tag.starts_with('[')
        && tag.ends_with(']')
        && tag.len() > 2
        && tag
            .trim_matches(['[', ']'])
            .bytes()
            .all(|b| b.is_ascii_uppercase())
    {
        return false;
    }
    trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || (trimmed.starts_with('"')
            && (trimmed.contains(':') || trimmed.ends_with(',') || trimmed.ends_with('"')))
}

fn compute_close(rows: &[(usize, &str)], start: usize, span: usize) -> Option<usize> {
    let mut bal = DelimBalance::default();
    let limit = start
        .saturating_add(span.saturating_mul(2))
        .min(rows.len().saturating_sub(1));
    let mut prev_line = rows.get(start)?.0;

    for cur in start..=limit {
        let &(line, text) = rows.get(cur)?;
        if cur > start && (line != prev_line.saturating_add(1) || text.trim().is_empty()) {
            return None;
        }
        prev_line = line;
        bal.feed_line(text);
        if bal.cursor == JsonCursor::Invalid {
            return None;
        }
        if bal.is_closed() {
            return Some(cur);
        }
    }
    None
}

fn evaluate_range(
    rows: &[(usize, &str)],
    start: usize,
    end: usize,
    query: &FactQuery,
    matches: &mut Vec<Option<MultilineMatch>>,
) -> RangeEval {
    let Some(slice) = rows.get(start..=end) else {
        return RangeEval::Incomplete;
    };
    let key = query.key().as_str();
    let mut maybe_has_key = false;
    for &(_, line) in slice {
        if line.contains(LINE_CLIPPED_MARKER) {
            return RangeEval::Incomplete;
        }
        // Any backslash can represent JSON/KV escapes (`\uXXXX`, `\"`, `\\`); never skip those.
        if !maybe_has_key && (line.contains(key) || line.contains('\\')) {
            maybe_has_key = true;
        }
    }
    if !maybe_has_key {
        return RangeEval::NoMatch;
    }
    let Some(node) = json::parse_multiline(slice) else {
        return RangeEval::Incomplete;
    };
    match json::match_and_extract(&node, key, query.fields()) {
        json::JsonMatchOutcome::NoMatch => RangeEval::NoMatch,
        json::JsonMatchOutcome::Matched {
            anchor,
            fields,
            status,
        } => {
            let ambiguous = matches!(status, json::JsonMatchStatus::AmbiguousIdentity);
            let match_id = matches.len();
            matches.push(Some(MultilineMatch {
                anchor: boundary::cap_anchor(&anchor),
                fields: if ambiguous { Vec::new() } else { fields },
                ambiguous_identity: ambiguous,
            }));
            RangeEval::Matched(match_id)
        }
    }
}
