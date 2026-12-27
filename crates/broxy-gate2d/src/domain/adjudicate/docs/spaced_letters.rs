use super::{CharSpan, MIN_SPACED_LETTERS, NormalizedText};

/// Returns `true` when `s` contains at least `MIN_SPACED_LETTERS` consecutive single-letter
/// alphabetic tokens separated by single ASCII spaces (e.g. `С Н И Л С`, `П а с п о р т`).
pub(super) fn has_spaced_letter_run(s: &str) -> bool {
    let mut run = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if !ch.is_alphabetic() {
            run = 0;
            continue;
        }
        if chars.peek().is_some_and(|c| c.is_alphabetic()) {
            run = 0;
            while chars.peek().is_some_and(|c| c.is_alphabetic()) {
                chars.next();
            }
            continue;
        }
        run += 1;
        if run >= MIN_SPACED_LETTERS {
            return true;
        }
        if chars.peek() == Some(&' ') {
            chars.next();
        } else {
            run = 0;
        }
    }
    false
}

/// Collapses runs of `>= MIN_SPACED_LETTERS` single-letter alphabetic tokens separated by
/// single ASCII spaces (`С Н И Л С` -> `СНИЛС`) while preserving exact byte-offset mapping.
pub(super) fn collapse_spaced_letters(input: &str) -> NormalizedText {
    let mut tokens: Vec<(usize, usize, bool)> = Vec::new();
    let mut i = 0usize;
    while let Some(rest) = input.get(i..) {
        let Some(ch) = rest.chars().next() else { break };
        if ch.is_alphabetic() {
            let len: usize = rest
                .chars()
                .take_while(|c| c.is_alphabetic())
                .map(char::len_utf8)
                .sum();
            let single = input
                .get(i..i + len)
                .is_some_and(|w| w.chars().count() == 1);
            tokens.push((i, i + len, single));
            i += len;
        } else {
            i += ch.len_utf8();
        }
    }
    let mut skip_spaces: Vec<usize> = Vec::new();
    let mut idx = 0usize;
    while let Some(&(_, end, single)) = tokens.get(idx) {
        if !single {
            idx += 1;
            continue;
        }
        let (mut run_end, mut prev_end) = (idx, end);
        while let Some(&(next_start, next_end, next_single)) = tokens.get(run_end + 1) {
            if next_single
                && next_start == prev_end + 1
                && input.as_bytes().get(prev_end) == Some(&b' ')
            {
                run_end += 1;
                prev_end = next_end;
            } else {
                break;
            }
        }
        if run_end + 1 - idx >= MIN_SPACED_LETTERS {
            for slot in idx..run_end {
                if let Some(&(_, tok_end, _)) = tokens.get(slot) {
                    skip_spaces.push(tok_end);
                }
            }
        }
        idx = run_end + 1;
    }
    let mut text = String::with_capacity(input.len());
    let mut spans = Vec::with_capacity(input.chars().count());
    let mut skip_cursor = 0usize;
    for (orig_start, ch) in input.char_indices() {
        if skip_spaces.get(skip_cursor).copied() == Some(orig_start) {
            skip_cursor += 1;
            continue;
        }
        let norm_start = text.len();
        text.push(ch);
        spans.push(CharSpan {
            norm_start,
            norm_end: text.len(),
            orig_start,
            orig_end: orig_start + ch.len_utf8(),
        });
    }
    NormalizedText {
        text,
        spans,
        obfuscated_chars: 0,
        stripped_invisibles: skip_spaces.len(),
    }
}
