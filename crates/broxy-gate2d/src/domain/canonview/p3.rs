//! Selective-P3 deterministic structured person detectors (ICAO MRZ Line 1, airline PNR,
//! and person-keyed `snake_case` log values).

use super::tables::{EN_STOPWORDS, SNAKE_PERSON_KEYS};
use crate::domain::wire::{Hit, Kind};
use std::ops::Range;

pub(super) fn overlaps_locked(start: usize, end: usize, locked: &[Range<usize>]) -> bool {
    locked.iter().any(|r| r.start < end && start < r.end)
}

pub(super) fn is_word_boundary_left(bytes: &[u8], pos: usize) -> bool {
    pos == 0
        || bytes
            .get(pos - 1)
            .is_some_and(|b| !b.is_ascii_alphanumeric() && *b != b'_')
}

pub(super) fn is_word_boundary_right(bytes: &[u8], pos: usize) -> bool {
    bytes
        .get(pos)
        .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
}

fn push_unique_hit(
    text: &str,
    start: usize,
    end: usize,
    locked: &[Range<usize>],
    out: &mut Vec<Hit>,
) {
    if start >= end || overlaps_locked(start, end, locked) {
        return;
    }
    let Some(sub) = text.get(start..end) else {
        return;
    };
    if !out.iter().any(|h| h.substring == sub) {
        out.push(Hit {
            substring: sub.to_owned(),
            kind: Kind::Person,
        });
    }
}

/// Scans ICAO MRZ Line 1 tokens (`P<RUS...<<...` or `PNRUS...<<...`).
fn scan_mrz_line1(text: &str, locked: &[Range<usize>], out: &mut Vec<Hit>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 15 <= bytes.len() {
        let is_prefix = is_word_boundary_left(bytes, i)
            && bytes.get(i) == Some(&b'P')
            && matches!(bytes.get(i + 1), Some(b'<' | b'N'))
            && bytes
                .get(i + 2..i + 5)
                .is_some_and(|cc| cc.iter().all(u8::is_ascii_uppercase));
        if !is_prefix {
            i += 1;
            continue;
        }
        let mut end = i + 5;
        while end < bytes.len()
            && end - (i + 5) < 44
            && bytes
                .get(end)
                .is_some_and(|b| b.is_ascii_uppercase() || *b == b'<')
        {
            end += 1;
        }
        if end - (i + 5) >= 10 && text.get(i..end).is_some_and(|seg| seg.contains("<<")) {
            push_unique_hit(text, i, end, locked, out);
            i = end;
        } else {
            i += 1;
        }
    }
}

/// Scans airline PNR tokens (`PAX: SURNAME/GIVEN`, `PASSENGER=SURNAME/GIVEN`, `NAME: SURNAME/GIVEN`).
fn scan_pnr(text: &str, locked: &[Range<usize>], out: &mut Vec<Hit>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let label_len = if text.get(i..).is_some_and(|s| s.starts_with("PASSENGER")) {
            Some(9)
        } else if text.get(i..).is_some_and(|s| s.starts_with("NAME")) {
            Some(4)
        } else if text.get(i..).is_some_and(|s| s.starts_with("PAX")) {
            Some(3)
        } else {
            None
        };
        let Some(llen) = label_len else {
            i += 1;
            continue;
        };
        if !is_word_boundary_left(bytes, i) {
            i += 1;
            continue;
        }
        let mut cur = i + llen;
        while bytes.get(cur).is_some_and(u8::is_ascii_whitespace) {
            cur += 1;
        }
        if !matches!(bytes.get(cur), Some(b':' | b'=')) {
            i += llen;
            continue;
        }
        cur += 1;
        while bytes.get(cur).is_some_and(u8::is_ascii_whitespace) {
            cur += 1;
        }
        let val_start = cur;
        let mut s1 = val_start;
        while bytes.get(s1).is_some_and(u8::is_ascii_uppercase) && s1 - val_start < 24 {
            s1 += 1;
        }
        if s1 - val_start >= 2 && bytes.get(s1) == Some(&b'/') {
            let mut s2 = s1 + 1;
            while bytes.get(s2).is_some_and(u8::is_ascii_uppercase) && s2 - (s1 + 1) < 24 {
                s2 += 1;
            }
            if s2 - (s1 + 1) >= 2 && is_word_boundary_right(bytes, s2) {
                push_unique_hit(text, val_start, s2, locked, out);
                i = s2;
                continue;
            }
        }
        i += llen;
    }
}

/// Scans person-keyed `snake_case` log values (e.g. `user_fio=rustem_khairullin`).
fn scan_snake_case_person(text: &str, locked: &[Range<usize>], out: &mut Vec<Hit>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) != Some(&b'=') {
            i += 1;
            continue;
        }
        let mut key_end = i;
        while key_end > 0 && bytes.get(key_end - 1).is_some_and(u8::is_ascii_whitespace) {
            key_end -= 1;
        }
        let mut key_start = key_end;
        while key_start > 0
            && bytes
                .get(key_start - 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            key_start -= 1;
        }
        let key_ok = is_word_boundary_left(bytes, key_start)
            && text
                .get(key_start..key_end)
                .is_some_and(|k| SNAKE_PERSON_KEYS.contains(&k.to_ascii_lowercase().as_str()));
        if !key_ok {
            i += 1;
            continue;
        }
        let mut val_start = i + 1;
        while bytes.get(val_start).is_some_and(u8::is_ascii_whitespace) {
            val_start += 1;
        }
        if let Some(val_end) = parse_snake_name(text, val_start) {
            push_unique_hit(text, val_start, val_end, locked, out);
            i = val_end;
        } else {
            i += 1;
        }
    }
}

fn parse_snake_name(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut cur = start;
    let mut parts = 0usize;
    let mut all_stop = true;
    while parts < 3 {
        let seg_start = cur;
        while bytes.get(cur).is_some_and(u8::is_ascii_alphabetic) && cur - seg_start < 24 {
            cur += 1;
        }
        if cur - seg_start < 2 {
            return None;
        }
        let seg = text.get(seg_start..cur)?.to_ascii_lowercase();
        all_stop &= EN_STOPWORDS.contains(&seg.as_str());
        parts += 1;
        if bytes.get(cur) == Some(&b'_') && parts < 3 {
            cur += 1;
        } else {
            break;
        }
    }
    if parts >= 2 && !all_stop && is_word_boundary_right(bytes, cur) {
        Some(cur)
    } else {
        None
    }
}

/// Deterministic Selective-P3 detector for ICAO MRZ Line 1, airline PNR, and person-keyed snake_case.
#[must_use]
pub fn detect_p3_structured_hits(text: &str, locked: &[Range<usize>]) -> Vec<Hit> {
    let mut out = Vec::new();
    scan_mrz_line1(text, locked, &mut out);
    scan_pnr(text, locked, &mut out);
    scan_snake_case_person(text, locked, &mut out);
    out
}
