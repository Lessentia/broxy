//! Unicode Format (`Cf`), horizontal space, and non-Latin script predicates plus
//! exact byte-offset projection for `Cf`-stripped scanning (pure Sans-I/O).

use super::lex::{Body, Evidence, Lexeme};
use super::patterns::DetectedSpan;

/// Returns true for every Unicode General Category `Cf` (Format) code point.
#[must_use]
pub const fn is_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Returns true for ASCII horizontal space, NBSP (`U+00A0`), narrow NBSP (`U+202F`),
/// and other Unicode horizontal space separators.
#[must_use]
pub const fn is_horizontal_space(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

/// Returns true for horizontal space or JSON line breaks (`\r`, `\n`).
#[must_use]
pub(in crate::domain) const fn is_json_space(ch: char) -> bool {
    is_horizontal_space(ch) || matches!(ch, '\r' | '\n')
}

/// Returns true for alphabetic letters outside ASCII and Latin-extended blocks
/// (Cyrillic, Greek, CJK, Arabic, Hebrew, etc.), preserving Latin simple-fold chars (`ſ`, `K`).
#[must_use]
pub(in crate::domain) fn is_non_latin_script(ch: char) -> bool {
    !ch.is_ascii() && ch.is_alphabetic() && !is_latin_extended(ch)
}

const fn is_latin_extended(ch: char) -> bool {
    matches!(
        ch,
        '\u{00C0}'..='\u{02AF}'
            | '\u{1D00}'..='\u{1DBF}'
            | '\u{1E00}'..='\u{1EFF}'
            | '\u{212A}'
            | '\u{2C60}'..='\u{2C7F}'
            | '\u{A720}'..='\u{A7FF}'
            | '\u{AB30}'..='\u{AB6F}'
            | '\u{FB00}'..='\u{FB06}'
            | '\u{FF21}'..='\u{FF3A}'
            | '\u{FF41}'..='\u{FF5A}'
    )
}

/// Fast-path check for whether `text` contains any Unicode `Cf` character.
#[must_use]
pub(in crate::domain) fn has_format_char(text: &str) -> bool {
    !text.is_ascii() && text.chars().any(is_format_char)
}

/// Owned `Cf`-stripped view with exact byte-offset projection back to original input.
pub(in crate::domain) struct CfView {
    pub clean: String,
    orig_starts: Vec<usize>,
    orig_ends: Vec<usize>,
    cf_before: Vec<bool>,
    orig_len: usize,
}

impl CfView {
    #[must_use]
    pub fn build(text: &str) -> Self {
        let mut clean = String::with_capacity(text.len());
        let mut orig_starts = Vec::with_capacity(text.len() + 1);
        let mut orig_ends = Vec::with_capacity(text.len() + 1);
        let mut cf_before = Vec::with_capacity(text.len() + 1);
        let mut prev_end = 0usize;
        let mut saw_cf = false;
        for (idx, ch) in text.char_indices() {
            let next_end = idx + ch.len_utf8();
            if is_format_char(ch) {
                saw_cf = true;
                continue;
            }
            let ch_len = ch.len_utf8();
            for b in 0..ch_len {
                orig_starts.push(idx + b);
                orig_ends.push(if b == 0 { prev_end } else { idx + b });
                cf_before.push(b == 0 && saw_cf);
            }
            clean.push(ch);
            prev_end = next_end;
            saw_cf = false;
        }
        orig_starts.push(text.len());
        orig_ends.push(prev_end);
        cf_before.push(saw_cf);
        Self {
            clean,
            orig_starts,
            orig_ends,
            cf_before,
            orig_len: text.len(),
        }
    }

    #[must_use]
    pub fn cf_slice(&self) -> &[bool] {
        &self.cf_before
    }

    #[must_use]
    pub fn orig_start(&self, clean_pos: usize) -> usize {
        self.orig_starts
            .get(clean_pos)
            .copied()
            .unwrap_or(self.orig_len)
    }

    #[must_use]
    pub fn orig_end(&self, clean_pos: usize) -> usize {
        self.orig_ends
            .get(clean_pos)
            .copied()
            .unwrap_or(self.orig_len)
    }

    #[must_use]
    pub fn orig_end_or_eof(&self, clean_pos: usize) -> usize {
        if clean_pos >= self.clean.len() {
            self.orig_len
        } else {
            self.orig_end(clean_pos)
        }
    }

    #[must_use]
    pub fn map_orig_to_clean_cut(&self, orig_cut: usize) -> usize {
        self.orig_starts.partition_point(|&p| p < orig_cut)
    }

    #[must_use]
    pub fn project_handles(&self, handles: &[(usize, usize)]) -> Vec<(usize, usize)> {
        handles
            .iter()
            .filter_map(|&(os, oe)| {
                let cs = self.orig_starts.partition_point(|&p| p < os);
                let ce = self.orig_ends.partition_point(|&p| p < oe);
                (cs < ce && ce <= self.clean.len()).then_some((cs, ce))
            })
            .collect()
    }

    #[must_use]
    pub fn project_span(&self, span: DetectedSpan) -> DetectedSpan {
        let start = self.orig_start(span.start);
        let end = self.orig_end(span.end).max(start);
        let context_start = self.orig_start(span.context_start).min(start);
        DetectedSpan {
            start,
            end,
            context_start,
            kind: span.kind,
        }
    }

    #[must_use]
    pub fn project_lexeme(&self, mut hit: Lexeme) -> Lexeme {
        let e = &hit.evidence;
        let context = self.orig_start(e.context);
        let start = self.orig_start(e.value_range.start);
        let end = if e.value_range.is_empty() {
            if matches!(hit.body, Body::Waiting(_)) && e.value_range.end >= self.clean.len() {
                self.orig_len
            } else {
                start
            }
        } else if !hit.accepted && e.value_range.end >= self.clean.len() {
            self.orig_len
        } else {
            self.orig_end(e.value_range.end).max(start)
        };
        hit.evidence = Evidence {
            context: context.min(start),
            value_range: start..end,
            kind: e.kind,
        };
        hit.body_start = hit.body_start.map(|p| self.orig_start(p));
        hit.checkpoint = hit.checkpoint.map(|(at, lead)| (self.orig_start(at), lead));
        hit
    }
}
