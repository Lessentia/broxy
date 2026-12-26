//! Lossless `AhoCorasick` anchor-gate with a `u32` rule bitmask for [`super::scan`].
//!
//! Computes a conservative superset of which anchored regex rules, split pairs, and
//! confusable-digit scanners can possibly match `text`. Any rule whose bit is `0`
//! is mathematically guaranteed to have zero matches.

use aho_corasick::{AhoCorasick, AhoCorasickKind, BuildError, MatchKind};
use std::sync::LazyLock;

const fn rbit(idx: u32) -> u32 {
    1 << idx
}

pub(super) const BIT_SERIES_PAIR: u32 = rbit(20);
pub(super) const BIT_MIL_SPLIT_PAIR: u32 = rbit(21);
pub(super) const BIT_CONFUSABLE: u32 = rbit(22);

const ALL_BITS: u32 = (1 << 23) - 1;
const SHORT_PATTERN_BITS: u32 = rbit(2) | rbit(3) | rbit(9) | rbit(10);
const BIT_PASSP_ALL: u32 =
    rbit(0) | rbit(1) | rbit(6) | rbit(7) | rbit(11) | rbit(12) | rbit(13) | BIT_CONFUSABLE;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Boundary {
    None,
    Left,
    Both,
}

type Stem = (&'static str, u32, Boundary);

const ASCII_STEMS: &[Stem] = &[
    ("oms", rbit(5) | BIT_CONFUSABLE, Boundary::Left),
    ("born", rbit(9), Boundary::Left),
    ("dob", rbit(9), Boundary::Left),
    ("passport", rbit(11) | BIT_CONFUSABLE, Boundary::Left),
    ("whatsapp", rbit(14), Boundary::Left),
    ("telegram", rbit(14), Boundary::Left),
    ("sms", rbit(14), Boundary::Left),
    ("snils", rbit(16) | BIT_CONFUSABLE, Boundary::Left),
    ("card", rbit(18), Boundary::Left),
    ("visa", rbit(18), Boundary::Left),
    ("mastercard", rbit(18), Boundary::Left),
    ("ip", rbit(19), Boundary::Left),
];

// Kept <= 64 patterns so `MatchKind::LeftmostFirst` activates Teddy SIMD prefiltering.
const FULL_STEMS: &[Stem] = &[
    ("пасп", BIT_PASSP_ALL, Boundary::None),
    ("документ", rbit(1), Boundary::Left),
    ("права", rbit(2), Boundary::Left),
    ("удостоверени", rbit(2), Boundary::Left),
    ("билет", rbit(3), Boundary::Left),
    ("военник", rbit(3), Boundary::Left),
    ("рожд", rbit(4) | rbit(9) | BIT_CONFUSABLE, Boundary::Left),
    ("родил", rbit(9), Boundary::Left),
    ("омс", rbit(5) | BIT_CONFUSABLE, Boundary::Left),
    ("oms", rbit(5) | BIT_CONFUSABLE, Boundary::Left),
    ("полис", rbit(5) | BIT_CONFUSABLE, Boundary::Left),
    ("енп", rbit(5) | BIT_CONFUSABLE, Boundary::Left),
    ("инн", rbit(8) | rbit(17), Boundary::Left),
    ("born", rbit(9), Boundary::Left),
    ("dob", rbit(9), Boundary::Left),
    ("расчетн", rbit(10), Boundary::Left),
    ("счет получателя", rbit(10), Boundary::Left),
    ("passport", rbit(11) | BIT_CONFUSABLE, Boundary::Left),
    ("для связи", rbit(14), Boundary::Left),
    ("для обратной связи", rbit(14), Boundary::Left),
    ("тел", rbit(14), Boundary::Left),
    ("мобил", rbit(14), Boundary::Left),
    ("звони", rbit(14), Boundary::Left),
    ("контакт", rbit(14), Boundary::Left),
    ("ватсап", rbit(14), Boundary::Left),
    ("whatsapp", rbit(14), Boundary::Left),
    ("telegram", rbit(14), Boundary::Left),
    ("перезвон", rbit(14), Boundary::Left),
    ("набер", rbit(14), Boundary::Left),
    ("смс", rbit(14), Boundary::Left),
    ("sms", rbit(14), Boundary::Left),
    ("номер", rbit(15), Boundary::Left),
    ("снилс", rbit(16) | BIT_CONFUSABLE, Boundary::None),
    ("snils", rbit(16) | BIT_CONFUSABLE, Boundary::Left),
    ("страх", rbit(16) | BIT_CONFUSABLE, Boundary::Left),
    ("карт", rbit(18), Boundary::Left),
    ("card", rbit(18), Boundary::Left),
    ("visa", rbit(18), Boundary::Left),
    ("mastercard", rbit(18), Boundary::Left),
    ("ip", rbit(19), Boundary::Left),
    ("айпи", rbit(19), Boundary::Left),
    ("хост", rbit(19), Boundary::Left),
    ("адрес", rbit(19), Boundary::Left),
    ("сервер", rbit(19), Boundary::Left),
    ("узла", rbit(19), Boundary::Left),
    ("узел", rbit(19), Boundary::Left),
    ("соединение с", rbit(19), Boundary::Left),
    ("подключен", rbit(19), Boundary::Left),
    ("вход с", rbit(19), Boundary::Left),
    (
        "сери",
        BIT_SERIES_PAIR | BIT_MIL_SPLIT_PAIR | BIT_CONFUSABLE,
        Boundary::Left,
    ),
    ("сер.", BIT_SERIES_PAIR | BIT_CONFUSABLE, Boundary::Left),
    ("сер", BIT_CONFUSABLE, Boundary::Both),
];

struct GateAutomata {
    ascii_overlap: AhoCorasick,
    full_fast: AhoCorasick,
    full_overlap: AhoCorasick,
}

static GATE: LazyLock<Result<GateAutomata, BuildError>> = LazyLock::new(|| {
    let ascii_needles: Vec<&str> = ASCII_STEMS.iter().map(|s| s.0).collect();
    let full_needles: Vec<&str> = FULL_STEMS.iter().map(|s| s.0).collect();
    let ascii_overlap = AhoCorasick::builder()
        .kind(Some(AhoCorasickKind::DFA))
        .ascii_case_insensitive(true)
        .build(&ascii_needles)?;
    let full_fast = AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostFirst)
        .build(&full_needles)?;
    let full_overlap = AhoCorasick::builder()
        .kind(Some(AhoCorasickKind::DFA))
        .build(&full_needles)?;
    Ok(GateAutomata {
        ascii_overlap,
        full_fast,
        full_overlap,
    })
});

pub(super) fn rule_bit(idx: usize) -> u32 {
    let Ok(shift) = u32::try_from(idx) else {
        return 0;
    };
    1u32.checked_shl(shift).unwrap_or(0)
}

/// Returns a bitmask of anchored detectors that could possibly match `text`.
pub(super) fn match_mask(text: &str) -> u32 {
    let Ok(gate) = &*GATE else {
        return ALL_BITS;
    };
    if text.is_ascii() {
        return collect_stems(&gate.ascii_overlap, text, ASCII_STEMS);
    }
    let folded = fold_for_gate(text);
    let mut mask = if gate.full_fast.is_match(&folded) {
        collect_stems(&gate.full_overlap, &folded, FULL_STEMS)
    } else {
        0
    };
    if (mask & SHORT_PATTERN_BITS) != SHORT_PATTERN_BITS {
        mask |= scan_short_patterns(&folded, mask);
    }
    mask
}

fn collect_stems(ac: &AhoCorasick, haystack: &str, stems: &[Stem]) -> u32 {
    let Ok(iter) = ac.try_find_overlapping_iter(haystack) else {
        return ALL_BITS;
    };
    let mut mask = 0u32;
    for mat in iter {
        let Some(&(_, bits, boundary)) = stems.get(mat.pattern().as_usize()) else {
            continue;
        };
        if (mask & bits) != bits && boundary_ok(haystack, mat.start(), mat.end(), boundary) {
            mask |= bits;
        }
    }
    mask
}

/// Folds `text` to lowercase with `ё -> е` and all Unicode simple-case-folding aliases
/// (`ſ -> s`, `K -> k`, Cyrillic Extended-C `ᲀ..=ᲆ`) so gate stems match `regex` `(?i)`.
fn fold_for_gate(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii() {
            out.push(ch.to_ascii_lowercase());
            continue;
        }
        match ch {
            'а'..='я' => out.push(ch),
            'А'..='Я' => {
                if let Some(low) = char::from_u32(u32::from(ch) + 0x20) {
                    out.push(low);
                }
            }
            'Ё' | 'ё' => out.push('е'),
            'ſ' => out.push('s'),
            'K' => out.push('k'),
            'ᲀ' => out.push('в'),
            'ᲁ' => out.push('д'),
            'ᲂ' => out.push('о'),
            'ᲃ' => out.push('с'),
            'ᲄ' | 'ᲅ' => out.push('т'),
            'ᲆ' => out.push('ъ'),
            other => out.extend(other.to_lowercase()),
        }
    }
    out
}

/// Zero-allocation O(N) check on folded UTF-8 bytes for short space/slash anchors:
/// `в\s*/?\s*у`, `вод\b\.?\s+`, `в\s*/\s*б`, `д\.?\s*р`, and `р\s*/\s*с`.
fn scan_short_patterns(folded: &str, mut mask: u32) -> u32 {
    let bytes = folded.as_bytes();
    let mut idx = 0usize;
    while let (Some(&b0), Some(&b1)) = (bytes.get(idx), bytes.get(idx + 1)) {
        if b0 == 0xD0 && b1 == 0xB2 {
            if (mask & (rbit(2) | rbit(3))) != (rbit(2) | rbit(3))
                && is_gate_left_boundary(folded, idx)
                && let Some(after_v) = folded.get(idx + 2..)
            {
                mask |= check_after_v(after_v);
            }
            idx += 2;
        } else if b0 == 0xD0 && b1 == 0xB4 {
            if (mask & rbit(9)) == 0
                && is_gate_left_boundary(folded, idx)
                && let Some(after_d) = folded.get(idx + 2..)
                && matches_d_r(after_d)
            {
                mask |= rbit(9);
            }
            idx += 2;
        } else if b0 == 0xD1 && b1 == 0x80 {
            if (mask & rbit(10)) == 0
                && is_gate_left_boundary(folded, idx)
                && let Some(after_r) = folded.get(idx + 2..)
                && matches_r_s(after_r)
            {
                mask |= rbit(10);
            }
            idx += 2;
        } else {
            idx += 1;
        }
        if (mask & SHORT_PATTERN_BITS) == SHORT_PATTERN_BITS {
            break;
        }
    }
    mask
}

fn check_after_v(after_v: &str) -> u32 {
    let mut bits = 0u32;
    if let Some(after_od) = after_v.strip_prefix("од") {
        let after_dot = after_od.strip_prefix('.').unwrap_or(after_od);
        if after_dot.chars().next().is_some_and(char::is_whitespace) {
            bits |= rbit(2);
        }
    }
    let trimmed = after_v.trim_start_matches(char::is_whitespace);
    if let Some(after_slash) = trimmed.strip_prefix('/') {
        let next = after_slash.trim_start_matches(char::is_whitespace);
        if next.starts_with('у') {
            bits |= rbit(2);
        } else if next.starts_with('б') {
            bits |= rbit(3);
        }
    } else if trimmed.starts_with('у') {
        bits |= rbit(2);
    }
    bits
}

fn matches_d_r(after_d: &str) -> bool {
    let after_dot = after_d.strip_prefix('.').unwrap_or(after_d);
    after_dot
        .trim_start_matches(char::is_whitespace)
        .starts_with('р')
}

fn matches_r_s(after_r: &str) -> bool {
    let trimmed = after_r.trim_start_matches(char::is_whitespace);
    let Some(after_slash) = trimmed.strip_prefix('/') else {
        return false;
    };
    after_slash
        .trim_start_matches(char::is_whitespace)
        .starts_with('с')
}

fn boundary_ok(text: &str, start: usize, end: usize, kind: Boundary) -> bool {
    match kind {
        Boundary::None => true,
        Boundary::Left => is_gate_left_boundary(text, start),
        Boundary::Both => is_gate_left_boundary(text, start) && is_gate_right_boundary(text, end),
    }
}

/// Conservative left word-boundary check: returns `false` only when the preceding char is
/// guaranteed to be `\w` in Rust `regex` (`Alphabetic`, ASCII digit, or `'_'`).
fn is_gate_left_boundary(text: &str, pos: usize) -> bool {
    text.get(..pos)
        .and_then(|s| s.chars().next_back())
        .is_none_or(|ch| !is_guaranteed_word_char(ch))
}

fn is_gate_right_boundary(text: &str, pos: usize) -> bool {
    text.get(pos..)
        .and_then(|s| s.chars().next())
        .is_none_or(|ch| !is_guaranteed_word_char(ch))
}

fn is_guaranteed_word_char(ch: char) -> bool {
    ch.is_alphabetic() || ch.is_ascii_digit() || ch == '_'
}
