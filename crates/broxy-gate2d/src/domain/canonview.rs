//! Invertible CanonView P0+P1+P3 normalization for Cyrillic and RF republic scripts
//! with exact UTF-8 byte-interval back-projection into the original string.

mod complete;
mod p3;
mod p3_translit;
mod tables;

pub use complete::extend_postal_index_and_particles;
pub use p3::detect_p3_structured_hits;
pub use p3_translit::{build_p3_translit_view, select_translit_hits, translit_latin_word_to_cyr};
pub use tables::republic_p1_map;

use broxy_ru_pii::{fold_confusable_to_cyrillic, is_invisible, normalize_space};
use broxy_vault::Zeroizing;
use std::ops::Range;
use tables::{is_cyrillic_ext, is_latin_republic_grapheme, ocr_digit_to_cyr};

/// One normalized-to-original UTF-8 byte edit recorded during P0+P1 projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditSpan {
    pub norm_start: usize,
    pub norm_end: usize,
    pub orig_start: usize,
    pub orig_end: usize,
}

/// Owned canonical local view with exact back-projection into original UTF-8 byte spans.
pub struct CanonView {
    text: Zeroizing<String>,
    edits: Vec<EditSpan>,
    protected: Vec<Range<usize>>,
    orig_len: usize,
}

/// One Latin-to-Cyrillic Selective-P3 transliteration span pair with exact UTF-8 byte coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslitSpan {
    pub orig_sub: String,
    pub cyr_sub: String,
    pub orig_range: Range<usize>,
    pub cyr_range: Range<usize>,
}

/// Selective-P3 Cyrillic projection of non-code Latin proper-name pairs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P3TranslitView {
    pub cyrillic_text: String,
    pub spans: Vec<TranslitSpan>,
}

fn is_segment_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '.' | ','
                | ';'
                | ':'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '='
                | '/'
                | '\\'
                | '<'
                | '>'
                | '"'
                | '\''
                | '|'
        )
}

fn validate_range(text: &str, span: &Range<usize>) -> Result<(), &'static str> {
    if span.is_empty() || !text.is_char_boundary(span.start) || !text.is_char_boundary(span.end) {
        return Err("invalid UTF-8 byte range");
    }
    Ok(())
}

fn merge_barriers(text: &str, spans: &[Range<usize>]) -> Result<Vec<Range<usize>>, &'static str> {
    let mut sorted = spans.to_vec();
    sorted.sort_unstable_by_key(|r| r.start);
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(sorted.len());
    for range in sorted {
        validate_range(text, &range)?;
        if let Some(last) = merged.last_mut()
            && range.start <= last.end
        {
            last.end = last.end.max(range.end);
            continue;
        }
        merged.push(range);
    }
    Ok(merged)
}

fn token_has_cyrillic_block(tok: &str) -> bool {
    tok.chars().any(|c| {
        matches!(c, '\u{0400}'..='\u{052F}') && (c.is_alphabetic() || matches!(c, 'Ӏ' | 'ӏ'))
    })
}

fn is_ocr_neighbor(ch: char) -> bool {
    (matches!(ch, '\u{0400}'..='\u{052F}') && is_cyrillic_ext(ch))
        || fold_confusable_to_cyrillic(ch).1
}

/// Builds an invertible CanonView P0+P1 projection preserving all `protected` byte intervals.
pub fn normalize_p0_p1(text: &str, protected: &[Range<usize>]) -> Result<CanonView, &'static str> {
    let barriers = merge_barriers(text, protected)?;
    let extra = text.bytes().filter(u8::is_ascii_alphanumeric).count();
    let mut buffer = Zeroizing::new(String::new());
    buffer
        .try_reserve_exact(text.len().saturating_add(extra))
        .map_err(|_| "projection too large")?;
    let mut view = CanonView {
        text: buffer,
        edits: Vec::new(),
        protected: Vec::new(),
        orig_len: text.len(),
    };
    let mut cursor = 0usize;
    for span in &barriers {
        let free = text
            .get(cursor..span.start)
            .ok_or("invalid free interval")?;
        view.project_segment(free, cursor)?;
        let locked = text
            .get(span.start..span.end)
            .ok_or("invalid protected interval")?;
        view.text.push_str(locked);
        cursor = span.end;
    }
    view.project_segment(text.get(cursor..).ok_or("invalid free tail")?, cursor)?;
    view.protected = barriers;
    Ok(view)
}

impl CanonView {
    /// Projected local view for inference and priors. Never emit directly as a user-facing span.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.as_str()
    }

    /// Maps a non-empty UTF-8 byte range in `self.text()` back to the original UTF-8 byte range,
    /// rejecting invalid boundaries or any overlap with `protected` intervals.
    pub fn original(&self, span: Range<usize>) -> Result<Range<usize>, &'static str> {
        validate_range(self.text(), &span)?;
        let left = self.edits.partition_point(|e| e.norm_end <= span.start);
        let right = self.edits.partition_point(|e| e.norm_start < span.end);
        let prior = |n: usize| self.edits.get(..n).and_then(|prefix| prefix.last());
        let start = if let Some(ed) = self.edits.get(left)
            && ed.norm_start < span.start
        {
            ed.orig_start
        } else {
            source_offset(prior(left), span.start)
        };
        let end = if let Some(ed) = prior(right)
            && ed.norm_end > span.end
        {
            ed.orig_end
        } else {
            source_offset(prior(right), span.end)
        };
        if start >= end || end > self.orig_len {
            return Err("invalid projected byte range");
        }
        let next = self.protected.partition_point(|r| r.end <= start);
        if self.protected.get(next).is_some_and(|r| r.start < end) {
            return Err("prediction overlaps a protected range");
        }
        Ok(start..end)
    }

    fn project_segment(&mut self, segment: &str, base: usize) -> Result<(), &'static str> {
        let mut tok_start: Option<usize> = None;
        for (i, ch) in segment.char_indices() {
            if is_segment_delimiter(ch) {
                if let Some(a) = tok_start.take() {
                    let tok = segment.get(a..i).ok_or("invalid token boundary")?;
                    self.project_token(tok, base + a);
                }
                let mapped = normalize_space(ch);
                let norm_start = self.text.len();
                self.text.push(mapped);
                if mapped != ch {
                    self.edits.push(EditSpan {
                        norm_start,
                        norm_end: self.text.len(),
                        orig_start: base + i,
                        orig_end: base + i + ch.len_utf8(),
                    });
                }
            } else {
                tok_start.get_or_insert(i);
            }
        }
        if let Some(a) = tok_start {
            let tok = segment.get(a..).ok_or("invalid token tail")?;
            self.project_token(tok, base + a);
        }
        Ok(())
    }

    fn project_token(&mut self, tok: &str, base: usize) {
        let tok_cyr_block = token_has_cyrillic_block(tok);
        let chars: Vec<(usize, char)> = tok.char_indices().collect();
        let len = chars.len();
        for (k, &(orig_rel, ch)) in chars.iter().enumerate() {
            let orig_start = base + orig_rel;
            let ctx = CharCtx {
                prev: k
                    .checked_sub(1)
                    .and_then(|idx| chars.get(idx))
                    .map(|&(_, c)| c),
                next: chars.get(k + 1).map(|&(_, c)| c),
                interior: k > 0 && k + 1 < len,
                tok_cyr: tok_cyr_block,
                tok_cyr_block,
            };
            self.emit_token_char(ch, orig_start..orig_start + ch.len_utf8(), ctx);
        }
    }

    fn emit_token_char(&mut self, ch: char, orig: Range<usize>, ctx: CharCtx) {
        let norm_start = self.text.len();
        if ctx.interior && is_invisible(ch) {
            self.record_edit(norm_start..norm_start, orig);
            return;
        }
        if ctx.interior
            && matches!(ch, '\u{2014}' | '\u{2013}' | '\u{2011}' | '\u{2010}')
            && ctx.prev.is_some_and(char::is_alphabetic)
            && ctx.next.is_some_and(char::is_alphabetic)
        {
            self.text.push('-');
            self.record_edit(norm_start..self.text.len(), orig);
            return;
        }
        let mapped = map_token_char(ch, ctx);
        self.text.push(mapped);
        if mapped != ch {
            self.record_edit(norm_start..self.text.len(), orig);
        }
    }

    fn record_edit(&mut self, norm: Range<usize>, orig: Range<usize>) {
        self.edits.push(EditSpan {
            norm_start: norm.start,
            norm_end: norm.end,
            orig_start: orig.start,
            orig_end: orig.end,
        });
    }
}

#[derive(Clone, Copy)]
struct CharCtx {
    prev: Option<char>,
    next: Option<char>,
    interior: bool,
    tok_cyr: bool,
    tok_cyr_block: bool,
}

fn map_token_char(ch: char, ctx: CharCtx) -> char {
    if let Some(mapped) = republic_p1_map(ch) {
        return if !is_latin_republic_grapheme(ch) || ctx.tok_cyr_block {
            mapped
        } else {
            ch
        };
    }
    if ctx.tok_cyr {
        let (folded, changed) = fold_confusable_to_cyrillic(ch);
        if changed {
            return folded;
        }
        if ctx.interior
            && let (Some(p), Some(n)) = (ctx.prev, ctx.next)
            && is_ocr_neighbor(p)
            && is_ocr_neighbor(n)
            && let Some(rep) = ocr_digit_to_cyr(ch, p.is_uppercase() && n.is_uppercase())
        {
            return rep;
        }
    }
    ch
}

fn source_offset(edit: Option<&EditSpan>, offset: usize) -> usize {
    match edit {
        Some(previous) => previous.orig_end + offset.saturating_sub(previous.norm_end),
        None => offset,
    }
}
