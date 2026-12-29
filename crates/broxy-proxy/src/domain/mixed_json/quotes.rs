//! Multi-line delimiter tracking (Rust raw strings, triple quotes, JS template backticks, PEM)
//! shared by both short-transcript boundary proofs and streaming mixed-output isolation.

use super::scan::{is_single_quote_opener, rust_raw_string_opener};

/// Tracks unclosed multi-line string/template/PEM contexts across physical lines and chunks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultilineQuoteState {
    in_raw: Option<usize>,
    triple_double: bool,
    triple_single: bool,
    delimiter: Option<u8>,
    escaped: bool,
    pem_depth: usize,
}

impl MultilineQuoteState {
    /// Returns true when any multi-line quote, JS template backtick, or PEM block is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.in_raw.is_some()
            || self.triple_double
            || self.triple_single
            || self.delimiter.is_some()
            || self.pem_depth > 0
    }

    /// Advances delimiter and PEM state across `text` (must contain non-JSON gaps only).
    pub fn advance(&mut self, text: &str) {
        self.advance_pem(text);
        let bytes = text.as_bytes();
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            if let Some(hashes) = self.in_raw {
                if b == b'"'
                    && bytes
                        .get(i + 1..i + 1 + hashes)
                        .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                {
                    self.in_raw = None;
                    i += 1 + hashes;
                } else {
                    i += 1;
                }
                continue;
            }
            // A template delimiter inside a literal is data. Keep the escape
            // across reads so a split escaped quote cannot close a literal.
            if let Some(delimiter) = self.delimiter {
                if self.escaped {
                    self.escaped = false;
                } else if b == b'\\' {
                    self.escaped = true;
                } else if delimiter == b {
                    self.delimiter = None;
                }
                i += 1;
                continue;
            }
            if self.triple_double || self.triple_single {
                if self.escaped {
                    self.escaped = false;
                    i += 1;
                } else if b == b'\\' {
                    self.escaped = true;
                    i += 1;
                } else if self.triple_double && bytes.get(i..i + 3) == Some(b"\"\"\"") {
                    self.triple_double = false;
                    i += 3;
                } else if self.triple_single && bytes.get(i..i + 3) == Some(b"'''") {
                    self.triple_single = false;
                    i += 3;
                } else {
                    i += 1;
                }
                continue;
            }
            if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                self.triple_double = true;
                i += 3;
                continue;
            }
            if bytes.get(i..i + 3) == Some(b"'''") {
                self.triple_single = true;
                i += 3;
                continue;
            }
            if let Some((hashes, next_i)) = rust_raw_string_opener(bytes, i) {
                self.in_raw = Some(hashes);
                i = next_i;
                continue;
            }
            if matches!(b, b'"' | b'`') || (b == b'\'' && is_single_quote_opener(bytes, i)) {
                self.delimiter = Some(b);
            }
            i += 1;
        }
    }

    fn advance_pem(&mut self, text: &str) {
        if !text.contains("-----BEGIN ") && !text.contains("-----END ") {
            return;
        }
        for line in text.lines() {
            if line.contains("-----BEGIN ") {
                self.pem_depth = self.pem_depth.saturating_add(1);
            }
            if line.contains("-----END ") {
                self.pem_depth = self.pem_depth.saturating_sub(1);
            }
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum GapState {
    #[default]
    Normal,
    Quoted(u8),
    TripleDouble,
    TripleSingle,
    InRawRust(usize),
}

/// Tracks single-line outer non-JSON quotes, raw strings, and brackets across skipped containers.
#[derive(Default)]
pub(super) struct GapTracker {
    state: GapState,
    brackets: Vec<u8>,
}

impl GapTracker {
    pub(super) fn advance_gap(&mut self, gap: &str) -> bool {
        advance_gap_state(gap, &mut self.state, &mut self.brackets)
    }

    pub(super) fn container_may_close_literal(&self, container: &str) -> bool {
        match self.state {
            GapState::Normal => false,
            GapState::Quoted(delimiter) => container.as_bytes().contains(&delimiter),
            GapState::TripleDouble => container.contains("\"\"\""),
            GapState::TripleSingle => container.contains("'''"),
            GapState::InRawRust(hashes) => contains_raw_rust_close(container.as_bytes(), hashes),
        }
    }

    pub(super) fn is_balanced(&self) -> bool {
        self.state == GapState::Normal && self.brackets.is_empty()
    }

    pub(super) fn is_balanced_gap(gap: &str) -> bool {
        let mut tracker = Self::default();
        tracker.advance_gap(gap) && tracker.is_balanced()
    }
}

fn contains_raw_rust_close(bytes: &[u8], hashes: usize) -> bool {
    let Some(len) = hashes.checked_add(1) else {
        return true;
    };
    bytes.windows(len).any(|window| {
        window
            .split_first()
            .is_some_and(|(&first, rest)| first == b'"' && rest.iter().all(|&c| c == b'#'))
    })
}

fn advance_gap_state(gap: &str, state: &mut GapState, brackets: &mut Vec<u8>) -> bool {
    let bytes = gap.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match *state {
            GapState::Normal => {
                if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                    *state = GapState::TripleDouble;
                    i += 3;
                    continue;
                }
                if bytes.get(i..i + 3) == Some(b"'''") {
                    *state = GapState::TripleSingle;
                    i += 3;
                    continue;
                }
                if let Some((hashes, next_i)) = rust_raw_string_opener(bytes, i) {
                    *state = GapState::InRawRust(hashes);
                    i = next_i;
                    continue;
                }
                match b {
                    b'"' | b'`' => *state = GapState::Quoted(b),
                    b'\'' if is_single_quote_opener(bytes, i) => *state = GapState::Quoted(b),
                    b'{' => brackets.push(b'}'),
                    b'[' => brackets.push(b']'),
                    b'}' | b']' if brackets.pop() != Some(b) => return false,
                    _ => {}
                }
                i += 1;
            }
            GapState::Quoted(delimiter) => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == delimiter {
                    *state = GapState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            GapState::TripleDouble | GapState::TripleSingle => {
                let close = if *state == GapState::TripleDouble {
                    b"\"\"\""
                } else {
                    b"'''"
                };
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if bytes.get(i..i + 3) == Some(close) {
                    *state = GapState::Normal;
                    i += 3;
                } else {
                    i += 1;
                }
            }
            GapState::InRawRust(hashes) => {
                if b == b'"'
                    && bytes
                        .get(i + 1..i + 1 + hashes)
                        .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                {
                    *state = GapState::Normal;
                    i += 1 + hashes;
                } else {
                    i += 1;
                }
            }
        }
    }
    true
}
