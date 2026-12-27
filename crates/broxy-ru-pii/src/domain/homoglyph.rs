//! Cyrillic/Latin confusable normalizer and zero-width stripper with exact byte-span mapping.

/// Maps one emitted normalized character slice back to its source byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharSpan {
    pub norm_start: usize,
    pub norm_end: usize,
    pub orig_start: usize,
    pub orig_end: usize,
}

/// Normalized view preserving exact byte-offset mapping back to the original string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedText {
    pub text: String,
    pub spans: Vec<CharSpan>,
    pub obfuscated_chars: usize,
    pub stripped_invisibles: usize,
}

impl NormalizedText {
    /// Maps a normalized byte range `norm_start..norm_end` back to original UTF-8 byte bounds.
    #[must_use]
    pub fn map_span(&self, norm_start: usize, norm_end: usize) -> Option<(usize, usize)> {
        if norm_start >= norm_end {
            return None;
        }
        if self.spans.is_empty() {
            if self.stripped_invisibles != 0
                || self.obfuscated_chars != 0
                || self.text.is_empty()
                || norm_start >= self.text.len()
            {
                return None;
            }
            let start = self.text.floor_char_boundary(norm_start);
            let end = self.text.ceil_char_boundary(norm_end.min(self.text.len()));
            return Some((start, end));
        }
        let first_idx = self.spans.partition_point(|s| s.norm_end <= norm_start);
        let last_idx = self.spans.partition_point(|s| s.norm_start < norm_end);
        if first_idx >= self.spans.len() || last_idx == 0 || last_idx <= first_idx {
            return None;
        }
        let first = self.spans.get(first_idx)?;
        let last = self.spans.get(last_idx - 1)?;
        Some((first.orig_start, last.orig_end))
    }
}

/// Strips zero-width/soft-hyphen invisibles and normalizes exotic spaces to ASCII `' '`.
/// Used before checksum scanning so inserted ZWSP/ZWNJ cannot evade digit validators.
#[must_use]
pub fn strip_invisibles(orig: &str) -> NormalizedText {
    let Some((prefix, tail)) = split_at_first_strip_change(orig) else {
        return NormalizedText {
            text: orig.to_owned(),
            spans: Vec::new(),
            obfuscated_chars: 0,
            stripped_invisibles: 0,
        };
    };

    let mut text = String::with_capacity(orig.len());
    text.push_str(prefix);
    let mut spans = Vec::with_capacity(orig.len().div_ceil(2));
    push_identity_prefix_spans(prefix, &mut spans);
    let first_change = prefix.len();
    let mut stripped_invisibles = 0usize;

    for (rel_start, ch) in tail.char_indices() {
        let orig_start = first_change + rel_start;
        let orig_end = orig_start + ch.len_utf8();
        if is_invisible(ch) {
            stripped_invisibles += 1;
            continue;
        }
        let mapped = normalize_space(ch);
        let norm_start = text.len();
        text.push(mapped);
        let norm_end = text.len();
        spans.push(CharSpan {
            norm_start,
            norm_end,
            orig_start,
            orig_end,
        });
    }

    NormalizedText {
        text,
        spans,
        obfuscated_chars: 0,
        stripped_invisibles,
    }
}

/// Produces a lowercase, `ё->е`, invisible-stripped, Latin-confusable-to-Cyrillic view.
/// Suitable for matching Russian dictionary entities and declined initials.
#[must_use]
pub fn normalize_for_match(orig: &str) -> NormalizedText {
    let mut text = String::with_capacity(orig.len());
    let mut spans = Vec::new();
    let mut identity = true;
    let mut obfuscated_chars = 0usize;
    let mut stripped_invisibles = 0usize;

    for (orig_start, ch) in orig.char_indices() {
        let orig_len = ch.len_utf8();
        if is_invisible(ch) {
            stripped_invisibles += 1;
            if identity {
                identity = false;
                materialize_identity_prefix(orig, orig_start, &mut spans);
            }
            continue;
        }
        let (folded, was_confusable) = fold_confusable_to_cyrillic(normalize_space(ch));
        if was_confusable {
            obfuscated_chars += 1;
        }
        let norm_start = text.len();
        let emitted = push_lowercase_folded(folded, &mut text);
        let norm_end = text.len();
        if identity {
            if !was_confusable && emitted == 1 && norm_end == norm_start + orig_len {
                continue;
            }
            identity = false;
            materialize_identity_prefix(orig, orig_start, &mut spans);
        }
        spans.push(CharSpan {
            norm_start,
            norm_end,
            orig_start,
            orig_end: orig_start + orig_len,
        });
    }

    NormalizedText {
        text,
        spans,
        obfuscated_chars,
        stripped_invisibles,
    }
}

/// Splits `orig` at the first invisible or exotic-space character using UTF-8 lead bytes.
/// Every char matched by `is_invisible` or `normalize_space` starts with `0xC2`, `0xE2`, or `0xEF`.
fn split_at_first_strip_change(orig: &str) -> Option<(&str, &str)> {
    let bytes = orig.as_bytes();
    let mut pos = 0usize;
    while let Some(tail) = bytes.get(pos..) {
        let rel = tail.iter().position(|&b| matches!(b, 0xC2 | 0xE2 | 0xEF))?;
        let idx = pos + rel;
        let rest = orig.get(idx..)?;
        let ch = rest.chars().next()?;
        if is_invisible(ch) || normalize_space(ch) != ch {
            return Some((orig.get(..idx)?, rest));
        }
        pos = idx + ch.len_utf8();
    }
    None
}

fn push_identity_prefix_spans(prefix: &str, spans: &mut Vec<CharSpan>) {
    for (start, ch) in prefix.char_indices() {
        let end = start + ch.len_utf8();
        spans.push(CharSpan {
            norm_start: start,
            norm_end: end,
            orig_start: start,
            orig_end: end,
        });
    }
}

fn materialize_identity_prefix(orig: &str, byte_end: usize, spans: &mut Vec<CharSpan>) {
    spans.reserve(orig.len().div_ceil(2));
    if let Some(prefix) = orig.get(..byte_end) {
        push_identity_prefix_spans(prefix, spans);
    }
}

#[inline]
fn fast_lowercase_folded(ch: char) -> Option<char> {
    if ch.is_ascii() {
        return Some(ch.to_ascii_lowercase());
    }
    match ch {
        'а'..='я' => Some(ch),
        'А'..='Я' => char::from_u32(u32::from(ch) + 0x20),
        'Ё' | 'ё' => Some('е'),
        _ => None,
    }
}

#[inline]
fn push_lowercase_folded(folded: char, text: &mut String) -> usize {
    if let Some(lower) = fast_lowercase_folded(folded) {
        text.push(lower);
        return 1;
    }
    let mut count = 0usize;
    for lower in folded.to_lowercase() {
        text.push(if lower == 'ё' { 'е' } else { lower });
        count += 1;
    }
    count
}

/// Returns true if an original span contains zero-width/invisible chars or Latin lookalikes.
#[must_use]
pub fn span_has_obfuscation(orig_slice: &str) -> bool {
    let mut has_cyrillic = false;
    let mut has_latin_confusable = false;
    for ch in orig_slice.chars() {
        if is_invisible(ch) || ch == '\u{00A0}' {
            return true;
        }
        if is_cyrillic(ch) {
            has_cyrillic = true;
        }
        if fold_confusable_to_cyrillic(ch).1 {
            has_latin_confusable = true;
        }
    }
    has_latin_confusable && (has_cyrillic || orig_slice.len() >= 2)
}

#[must_use]
pub const fn is_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

#[must_use]
pub const fn normalize_space(ch: char) -> char {
    match ch {
        '\u{00A0}' | '\u{2002}' | '\u{2003}' | '\u{2007}' | '\u{2009}' | '\u{202F}' => ' ',
        other => other,
    }
}

/// Maps visually identical Latin letters to their Cyrillic counterparts.
#[must_use]
pub const fn fold_confusable_to_cyrillic(ch: char) -> (char, bool) {
    match ch {
        'A' => ('А', true),
        'B' => ('В', true),
        'C' => ('С', true),
        'E' => ('Е', true),
        'H' => ('Н', true),
        'K' => ('К', true),
        'M' => ('М', true),
        'O' => ('О', true),
        'P' => ('Р', true),
        'T' => ('Т', true),
        'X' => ('Х', true),
        'a' => ('а', true),
        'c' => ('с', true),
        'e' => ('е', true),
        'o' => ('о', true),
        'p' => ('р', true),
        'x' => ('х', true),
        'y' => ('у', true),
        other => (other, false),
    }
}

#[must_use]
pub const fn is_cyrillic(ch: char) -> bool {
    matches!(ch, '\u{0400}'..='\u{04FF}')
}
