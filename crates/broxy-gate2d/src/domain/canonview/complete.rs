//! CanonView span completion: extends projected `Address` spans across 6-digit RF postal indices
//! and trailing apartment/house tails, and `Person` spans across trailing particles, initials,
//! and hyphen/em-dash compounds without crossing armored lock ranges.

use super::tables::is_cyrillic_ext;
use crate::domain::{
    adjudicate::extend_trailing_name_suffix,
    wire::{Hit, Kind},
};
use std::ops::Range;

const ADDRESS_TAIL_PREFIXES: &[&str] = &[
    "г.",
    "с.",
    "п.",
    "ул.",
    "пр.",
    "д.",
    "дом",
    "кв.",
    "корп.",
    "стр.",
];

const HOUSE_MARKERS: &[&str] = &[
    "д.",
    "дом ",
    "кв.",
    "корп.",
    "стр.",
    "оф.",
    "каб.",
    "подъезд",
];

const REPUBLIC_PREFIXES: &[&str] = &[
    "РТ",
    "РБ",
    "РД",
    "ЧР",
    "РИ",
    "КБР",
    "КЧР",
    "РС(Я)",
    "РСО-Алания",
    "РСО",
    "Чувашская Республика",
    "Удмуртская Республика",
    "Марий Эл",
    "Тыва",
    "Бурятия",
];

fn overlaps_locked(start: usize, end: usize, locked: &[Range<usize>]) -> bool {
    locked.iter().any(|r| r.start < end && start < r.end)
}

fn has_house_marker(text: &str) -> bool {
    let low = text.to_lowercase().replace('ё', "е");
    HOUSE_MARKERS.iter().any(|m| low.contains(m))
}

fn is_rf_postal_index(slice: &str) -> bool {
    let b = slice.as_bytes();
    b.len() == 6
        && b.first().is_some_and(|c| (b'1'..=b'6').contains(c))
        && b.iter().all(u8::is_ascii_digit)
}

fn strip_optional_republic_tail(prefix: &str) -> &str {
    let trimmed = prefix.trim_end();
    let Some(before_comma) = trimmed.strip_suffix(',') else {
        return prefix;
    };
    let candidate = before_comma.trim_end();
    for rep in REPUBLIC_PREFIXES {
        if let Some(head) = candidate.strip_suffix(rep) {
            let head_t = head.trim_end();
            if head_t.ends_with(',') {
                return head_t;
            }
        }
    }
    if let Some(rep_pos) = candidate.rfind("Республика ") {
        let head = candidate.get(..rep_pos).unwrap_or("").trim_end();
        if head.ends_with(',') {
            return head;
        }
    }
    prefix
}

fn extend_left_postal_index(text: &str, start: usize) -> usize {
    let Some(prefix) = text.get(..start) else {
        return start;
    };
    let reduced = strip_optional_republic_tail(prefix);
    let Some(before_comma) = reduced.trim_end().strip_suffix(',') else {
        return start;
    };
    let before_num = before_comma.trim_end();
    if before_num.len() < 6 {
        return start;
    }
    let idx_start = before_num.len() - 6;
    let boundary_ok = idx_start == 0
        || before_num
            .get(..idx_start)
            .and_then(|s| s.chars().next_back())
            .is_some_and(|c| !c.is_alphanumeric());
    if boundary_ok && before_num.get(idx_start..).is_some_and(is_rf_postal_index) {
        idx_start
    } else {
        start
    }
}

fn extend_right_address_tail(text: &str, mut end: usize) -> usize {
    while let Some(after_comma) = text.get(end..).and_then(|r| r.strip_prefix(',')) {
        let ws_len: usize = after_comma
            .chars()
            .take_while(|c| matches!(c, ' ' | '\t' | '\u{a0}'))
            .map(char::len_utf8)
            .sum();
        let Some(after_ws) = after_comma.get(ws_len..) else {
            break;
        };
        let Some(marker) = ADDRESS_TAIL_PREFIXES
            .iter()
            .find(|m| after_ws.starts_with(*m))
        else {
            break;
        };
        let after_marker = after_ws.get(marker.len()..).unwrap_or("");
        let ws2_len: usize = after_marker
            .chars()
            .take_while(|c| matches!(c, ' ' | '\t' | '\u{a0}'))
            .map(char::len_utf8)
            .sum();
        if ws2_len == 0 {
            break;
        }
        let body = after_marker.get(ws2_len..).unwrap_or("");
        let body_len: usize = body
            .chars()
            .take(30)
            .take_while(|c| !matches!(c, '.' | ',' | ';' | '\n' | '\r'))
            .map(char::len_utf8)
            .sum();
        if body_len == 0 {
            break;
        }
        let trimmed_len = body.get(..body_len).map_or(0, |s| s.trim_end().len());
        if trimmed_len == 0 {
            break;
        }
        end += 1 + ws_len + marker.len() + ws2_len + trimmed_len;
    }
    end
}

fn extend_right_initials(text: &str, end: usize) -> usize {
    let Some(rest) = text.get(end..) else {
        return end;
    };
    let ws1: usize = rest
        .chars()
        .take_while(|c| matches!(c, ' ' | '\t' | '\u{a0}'))
        .map(char::len_utf8)
        .sum();
    if ws1 == 0 {
        return end;
    }
    let Some(s1) = rest.get(ws1..) else {
        return end;
    };
    let mut chars1 = s1.chars();
    let (Some(c1), Some('.')) = (chars1.next(), chars1.next()) else {
        return end;
    };
    if !c1.is_uppercase() || !is_cyrillic_ext(c1) {
        return end;
    }
    let after1 = chars1.as_str();
    let ws2: usize = after1
        .chars()
        .take_while(|c| matches!(c, ' ' | '\t' | '\u{a0}'))
        .map(char::len_utf8)
        .sum();
    let Some(s2) = after1.get(ws2..) else {
        return end;
    };
    let mut chars2 = s2.chars();
    let (Some(c2), Some('.')) = (chars2.next(), chars2.next()) else {
        return end;
    };
    if !c2.is_uppercase() || !is_cyrillic_ext(c2) {
        return end;
    }
    end + ws1 + c1.len_utf8() + 1 + ws2 + c2.len_utf8() + 1
}

fn extend_right_hyphen_part(text: &str, end: usize) -> usize {
    let Some(rest) = text.get(end..) else {
        return end;
    };
    let Some(sep) = rest.chars().next() else {
        return end;
    };
    if !matches!(sep, '-' | '‑' | '–' | '—') {
        return end;
    }
    let after = rest.get(sep.len_utf8()..).unwrap_or("");
    let word_len: usize = after
        .chars()
        .take_while(|c| c.is_alphabetic() || is_cyrillic_ext(*c))
        .map(char::len_utf8)
        .sum();
    if word_len > 0 {
        end + sep.len_utf8() + word_len
    } else {
        end
    }
}

/// Extends projected `Address` spans across 6-digit RF postal indices and `Person` spans across
/// trailing particles/initials/em-dash compounds without crossing `locked` intervals.
#[must_use]
pub fn extend_postal_index_and_particles(
    text: &str,
    hits: Vec<Hit>,
    locked: &[Range<usize>],
) -> Vec<Hit> {
    if hits.is_empty() {
        return hits;
    }
    let mut out: Vec<Hit> = Vec::with_capacity(hits.len());
    for hit in hits {
        let mut matched_any = false;
        for (pos, _) in text.match_indices(&hit.substring) {
            matched_any = true;
            let mut range = pos..pos + hit.substring.len();
            if hit.kind == Kind::Address || has_house_marker(&hit.substring) {
                range.start = extend_left_postal_index(text, range.start);
                range.end = extend_right_address_tail(text, range.end);
            }
            if hit.kind == Kind::Person {
                extend_trailing_name_suffix(text, &mut range);
                range.end = extend_right_initials(text, range.end);
                range.end = extend_right_hyphen_part(text, range.end);
            }
            let cand = if !overlaps_locked(range.start, range.end, locked) {
                text.get(range).unwrap_or(hit.substring.as_str())
            } else {
                hit.substring.as_str()
            };
            if !out
                .iter()
                .any(|h| h.substring == cand && h.kind == hit.kind)
            {
                out.push(Hit {
                    substring: cand.to_owned(),
                    kind: hit.kind,
                });
            }
        }
        if !matched_any
            && !out
                .iter()
                .any(|h| h.substring == hit.substring && h.kind == hit.kind)
        {
            out.push(hit);
        }
    }
    out
}
