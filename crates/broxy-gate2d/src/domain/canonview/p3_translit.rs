//! Gated Selective-P3 Latin-to-Cyrillic transliteration view for non-code Latin proper-name pairs.

use super::{
    P3TranslitView, TranslitSpan,
    p3::{is_word_boundary_left, is_word_boundary_right, overlaps_locked},
    tables::{EN_STOPWORDS, LATIN_DIGRAPHS, TRANSLIT_PARTICLES, latin_single_to_cyr},
};
use crate::domain::{
    adjudicate::Genre,
    wire::{Hit, Kind},
};
use std::ops::Range;

/// Transliterates one Latin word to Cyrillic preserving title/upper case.
#[must_use]
pub fn translit_latin_word_to_cyr(word: &str) -> String {
    if word.is_empty() {
        return String::new();
    }
    let title_case = word.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && word.bytes().skip(1).all(|b| b.is_ascii_lowercase());
    let all_upper = word.len() >= 2 && word.bytes().all(|b| b.is_ascii_uppercase());
    let low = word.to_ascii_lowercase();
    let mut cyr = String::with_capacity(word.len() * 2);
    let mut i = 0usize;
    while let Some(rest) = low.get(i..) {
        if rest.is_empty() {
            break;
        }
        if let Some((dg, rep)) = LATIN_DIGRAPHS.iter().find(|(dg, _)| rest.starts_with(dg)) {
            cyr.push_str(rep);
            i += dg.len();
            continue;
        }
        let Some(first) = rest.chars().next() else {
            break;
        };
        if let Ok(b) = u8::try_from(first)
            && let Some(rep) = latin_single_to_cyr(b)
        {
            cyr.push_str(rep);
        } else {
            cyr.push(first);
        }
        i += first.len_utf8();
    }
    if all_upper {
        cyr.to_uppercase()
    } else if title_case {
        let mut chars = cyr.chars();
        let Some(head) = chars.next() else {
            return cyr;
        };
        let mut titled = head.to_uppercase().to_string();
        titled.push_str(chars.as_str());
        titled
    } else {
        cyr
    }
}

fn translit_latin_span(span: &str) -> String {
    let mut out = String::with_capacity(span.len() * 2);
    let mut start: Option<usize> = None;
    for (idx, ch) in span.char_indices().chain(std::iter::once((span.len(), ' '))) {
        if ch.is_ascii_alphabetic() {
            start.get_or_insert(idx);
            continue;
        }
        if let Some(a) = start.take()
            && let Some(word) = span.get(a..idx)
        {
            out.push_str(&translit_latin_word_to_cyr(word));
        }
        if idx < span.len() {
            out.push(ch);
        }
    }
    out
}

fn parse_title_word(bytes: &[u8], start: usize, allow_hyphen: bool) -> Option<usize> {
    if !is_word_boundary_left(bytes, start) || !bytes.get(start).is_some_and(u8::is_ascii_uppercase)
    {
        return None;
    }
    let mut end = start + 1;
    while bytes.get(end).is_some_and(u8::is_ascii_lowercase) && end - start <= 21 {
        end += 1;
    }
    if end - start < 2 {
        return None;
    }
    if allow_hyphen && bytes.get(end) == Some(&b'-') {
        let h_start = end + 1;
        let mut h_end = h_start;
        while bytes.get(h_end).is_some_and(u8::is_ascii_alphabetic) && h_end - h_start <= 16 {
            h_end += 1;
        }
        if h_end - h_start >= 2 {
            end = h_end;
        }
    }
    is_word_boundary_right(bytes, end).then_some(end)
}

fn skip_inline_spaces(bytes: &[u8], mut pos: usize) -> usize {
    while bytes.get(pos).is_some_and(|b| matches!(b, b' ' | b'\t')) {
        pos += 1;
    }
    pos
}

fn next_translit_pair(text: &str, from: usize, locked: &[Range<usize>]) -> Option<Range<usize>> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        let Some(w1_end) = parse_title_word(bytes, i, true) else {
            i += 1;
            continue;
        };
        let sp = skip_inline_spaces(bytes, w1_end);
        if sp == w1_end {
            i = w1_end;
            continue;
        }
        let Some(w2_end) = parse_title_word(bytes, sp, false) else {
            i = w1_end;
            continue;
        };
        if w2_end - sp < 3 {
            i = w1_end;
            continue;
        }
        let end = extend_pair_tail(text, bytes, i, w2_end, locked);
        if !overlaps_locked(i, end, locked)
            && let Some(slice) = text.get(i..end)
            && !pair_has_stopword(slice)
        {
            return Some(i..end);
        }
        i = w1_end;
    }
    None
}

fn is_non_stopword_title(text: &str, bytes: &[u8], start: usize) -> Option<usize> {
    let end = parse_title_word(bytes, start, false)?;
    (end - start >= 3
        && text
            .get(start..end)
            .is_some_and(|w| !EN_STOPWORDS.contains(&w.to_ascii_lowercase().as_str())))
    .then_some(end)
}

fn extend_pair_tail(
    text: &str,
    bytes: &[u8],
    pair_start: usize,
    w2_end: usize,
    locked: &[Range<usize>],
) -> usize {
    let sp2 = skip_inline_spaces(bytes, w2_end);
    if sp2 == w2_end {
        return w2_end;
    }
    if let Some(w3_end) = is_non_stopword_title(text, bytes, sp2)
        && !overlaps_locked(pair_start, w3_end, locked)
    {
        let sp3 = skip_inline_spaces(bytes, w3_end);
        let has_next_pair = sp3 > w3_end
            && is_non_stopword_title(text, bytes, sp3)
                .is_some_and(|w4_end| !overlaps_locked(sp2, w4_end, locked));
        if has_next_pair {
            return w2_end;
        }
        return if sp3 > w3_end {
            extend_translit_particle(text, bytes, sp3, w3_end)
        } else {
            w3_end
        };
    }
    extend_translit_particle(text, bytes, sp2, w2_end)
}

fn extend_translit_particle(text: &str, bytes: &[u8], sp: usize, fallback_end: usize) -> usize {
    let mut p_end = sp;
    while bytes.get(p_end).is_some_and(u8::is_ascii_lowercase) {
        p_end += 1;
    }
    let ok = is_word_boundary_right(bytes, p_end)
        && text.get(sp..p_end).is_some_and(|p| TRANSLIT_PARTICLES.contains(&p));
    if ok { p_end } else { fallback_end }
}

fn pair_has_stopword(slice: &str) -> bool {
    let mut checked = 0usize;
    for part in slice.split(|c: char| c.is_whitespace() || c == '-').filter(|p| !p.is_empty()) {
        if EN_STOPWORDS.contains(&part.to_ascii_lowercase().as_str()) {
            return true;
        }
        checked += 1;
        if checked >= 2 {
            break;
        }
    }
    checked < 2
}

const WINDOW_THRESHOLD_BYTES: usize = 512;
const WINDOW_CONTEXT_BYTES: usize = 80;

fn merge_translit_windows(
    text: &str,
    matches: &[Range<usize>],
    locked: &[Range<usize>],
) -> Vec<(usize, usize)> {
    let mut windows: Vec<(usize, usize)> = Vec::new();
    for range in matches {
        let mut ws = text.floor_char_boundary(range.start.saturating_sub(WINDOW_CONTEXT_BYTES));
        let mut we = text
            .ceil_char_boundary(range.end.saturating_add(WINDOW_CONTEXT_BYTES).min(text.len()));
        for lock in locked {
            if lock.start < ws && ws < lock.end {
                ws = lock.start;
            }
            if lock.start < we && we < lock.end {
                we = lock.end;
            }
        }
        if let Some((_, last_end)) = windows.last_mut()
            && ws <= *last_end
        {
            *last_end = (*last_end).max(we);
        } else {
            windows.push((ws, we));
        }
    }
    windows
}

fn project_translit_windows(
    text: &str,
    matches: &[Range<usize>],
    windows: &[(usize, usize)],
) -> P3TranslitView {
    let cap: usize = windows.iter().map(|(a, b)| (b - a) * 2).sum();
    let mut cyrillic_text = String::with_capacity(cap);
    let mut spans = Vec::with_capacity(matches.len());
    let mut match_idx = 0usize;
    for (win_i, &(ws, we)) in windows.iter().enumerate() {
        if win_i > 0 {
            cyrillic_text.push('\n');
        }
        let mut pos = ws;
        while let Some(range) = matches.get(match_idx)
            && range.end <= we
        {
            if let Some(head) = text.get(pos..range.start) {
                cyrillic_text.push_str(head);
            }
            if let Some(orig) = text.get(range.clone()) {
                let cyr = translit_latin_span(orig);
                let cyr_start = cyrillic_text.len();
                cyrillic_text.push_str(&cyr);
                spans.push(TranslitSpan {
                    orig_sub: orig.to_owned(),
                    cyr_sub: cyr,
                    orig_range: range.clone(),
                    cyr_range: cyr_start..cyrillic_text.len(),
                });
            }
            pos = range.end;
            match_idx += 1;
        }
        if let Some(tail) = text.get(pos..we) {
            cyrillic_text.push_str(tail);
        }
    }
    P3TranslitView {
        cyrillic_text,
        spans,
    }
}

/// Builds a gated Selective-P3 transliteration view covering ALL non-code Latin proper-name pairs.
/// On long texts (`> 512` bytes), projects merged `±80`-byte UTF-8 context windows around all
/// matched pairs while keeping armored locked ranges intact and exact byte coordinates preserved.
#[must_use]
pub fn build_p3_translit_view(
    text: &str,
    genre: Genre,
    locked: &[Range<usize>],
) -> Option<P3TranslitView> {
    if genre == Genre::Code {
        return None;
    }
    let mut matches = Vec::new();
    let mut cur = 0usize;
    while let Some(range) = next_translit_pair(text, cur, locked) {
        cur = range.end;
        matches.push(range);
    }
    if matches.is_empty() {
        return None;
    }
    let windows = if text.len() > WINDOW_THRESHOLD_BYTES {
        merge_translit_windows(text, &matches, locked)
    } else {
        vec![(0, text.len())]
    };
    Some(project_translit_windows(text, &matches, &windows))
}

/// Selects original Latin spans whose exact Cyrillic byte coordinates overlap a predicted span,
/// failing closed if any matched original span intersects a protected byte range.
pub fn select_translit_hits(
    view: &P3TranslitView,
    locked: &[Range<usize>],
    s_spans: &[(Range<usize>, Kind)],
    b_spans: &[(Range<usize>, Kind)],
) -> Result<Vec<Hit>, &'static str> {
    let mut out = Vec::new();
    for sp in &view.spans {
        let matched = s_spans.iter().chain(b_spans.iter()).any(|(r, _)| {
            !r.is_empty() && r.start < sp.cyr_range.end && sp.cyr_range.start < r.end
        });
        if !matched {
            continue;
        }
        if locked
            .iter()
            .any(|l| l.start < sp.orig_range.end && sp.orig_range.start < l.end)
        {
            return Err("armored lock violation in p3 translit span");
        }
        if !out.iter().any(|h: &Hit| h.substring == sp.orig_sub) {
            out.push(Hit {
                substring: sp.orig_sub.to_owned(),
                kind: Kind::Person,
            });
        }
    }
    Ok(out)
}
