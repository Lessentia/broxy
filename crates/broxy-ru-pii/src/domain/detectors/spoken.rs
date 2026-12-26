//! Spoken Russian numeral-word PII sequences following an explicit document or code anchor.

use crate::domain::detectors::context::fold_lower_ru;
use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

const UNITS: &[&str] = &[
    "ноль",
    "нуль",
    "один",
    "одна",
    "одно",
    "единица",
    "два",
    "две",
    "двойка",
    "три",
    "тройка",
    "четыре",
    "четверка",
    "пять",
    "пятерка",
    "шесть",
    "шестерка",
    "семь",
    "семерка",
    "восемь",
    "восьмерка",
    "девять",
    "девятка",
];

const TEENS: &[&str] = &[
    "десять",
    "одиннадцать",
    "двенадцать",
    "тринадцать",
    "четырнадцать",
    "пятнадцать",
    "шестнадцать",
    "семнадцать",
    "восемнадцать",
    "девятнадцать",
];

const TENS: &[&str] = &[
    "двадцать",
    "тридцать",
    "сорок",
    "пятьдесят",
    "шестьдесят",
    "семьдесят",
    "восемьдесят",
    "девяносто",
];

const HUNDREDS: &[&str] = &[
    "сто",
    "двести",
    "триста",
    "четыреста",
    "пятьсот",
    "шестьсот",
    "семьсот",
    "восемьсот",
    "девятьсот",
];

const THOUSANDS: &[&str] = &["тысяча", "тысячи", "тысяч"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum NumeralKind {
    Unit,
    Teen,
    Ten,
    Hundred,
    Thousand,
}

const ANCHORS: &[(&str, RuEntityKind, usize, bool)] = &[
    ("снилс", RuEntityKind::Snils, 6, false),
    ("паспорт", RuEntityKind::PassportRf, 6, false),
    ("водительск", RuEntityKind::IdentityDocument, 6, false),
    ("в/у", RuEntityKind::IdentityDocument, 6, true),
    ("права", RuEntityKind::IdentityDocument, 6, true),
    ("военн", RuEntityKind::IdentityDocument, 6, false),
    ("военник", RuEntityKind::IdentityDocument, 6, false),
    ("удостоверен", RuEntityKind::IdentityDocument, 6, false),
    ("свидетельств", RuEntityKind::IdentityDocument, 6, false),
    ("омс", RuEntityKind::OmsPolicy, 6, true),
    ("полис", RuEntityKind::OmsPolicy, 6, false),
    ("инн", RuEntityKind::InnPerson, 6, true),
    ("карт", RuEntityKind::IdentityDocument, 6, false),
    ("телефон", RuEntityKind::PhoneRf, 6, false),
    ("cvv", RuEntityKind::IdentityDocument, 3, true),
    ("cvc", RuEntityKind::IdentityDocument, 3, true),
    ("пин", RuEntityKind::IdentityDocument, 3, true),
];

/// Scans `text` for spoken Russian numeral-word sequences immediately after explicit PII anchors.
pub(super) fn scan(text: &str, out: &mut Vec<DetectedRuSpan>) {
    if text.len() < 9 || text.is_ascii() {
        return;
    }
    let mut buf = [0u8; 32];
    let mut cursor = 0usize;
    while let Some((w_start, w_end)) = next_word(text, cursor) {
        let Some(slice) = text.get(w_start..w_end) else {
            break;
        };
        if !(6..=24).contains(&slice.len()) || slice.as_bytes().first().is_some_and(u8::is_ascii) {
            cursor = w_end;
            continue;
        }
        let Some(folded) = fold_word_stack(slice, &mut buf) else {
            cursor = w_end;
            continue;
        };
        let Some(first_kind) = classify_numeral(folded) else {
            cursor = w_end;
            continue;
        };
        let Some((kind, min_digits)) = classify_prefix(text, w_start) else {
            cursor = w_end;
            continue;
        };
        let (last_end, numeral_words, digits) = extend_spoken_run(text, w_end, first_kind);
        let single_hundred_cvc =
            min_digits == 3 && numeral_words == 1 && first_kind == NumeralKind::Hundred;
        if (numeral_words >= 2 || single_hundred_cvc) && digits >= min_digits {
            out.push(DetectedRuSpan {
                start: w_start,
                end: last_end,
                kind,
                basis: DetectionBasis::ContextVerified,
                canonical_key: None,
            });
            cursor = last_end;
            continue;
        }
        cursor = w_end;
    }
}

fn next_word(text: &str, from: usize) -> Option<(usize, usize)> {
    let tail = text.get(from..)?;
    let mut iter = tail.char_indices();
    let (rel_start, _) = iter.find(|&(_, ch)| ch.is_alphabetic())?;
    let rel_end = iter
        .find(|&(_, ch)| !ch.is_alphabetic())
        .map_or(tail.len(), |(idx, _)| idx);
    Some((from + rel_start, from + rel_end))
}

fn fold_word_stack<'a>(slice: &str, buf: &'a mut [u8; 32]) -> Option<&'a str> {
    let mut len = 0usize;
    for ch in slice.chars() {
        for lower in ch.to_lowercase() {
            let folded = if lower == 'ё' { 'е' } else { lower };
            let n = folded.len_utf8();
            let dst = buf.get_mut(len..len + n)?;
            let _ = folded.encode_utf8(dst);
            len += n;
        }
    }
    std::str::from_utf8(buf.get(..len)?).ok()
}

fn classify_prefix(text: &str, pos: usize) -> Option<(RuEntityKind, usize)> {
    let win_start = text.floor_char_boundary(pos.saturating_sub(96));
    let before = text.get(win_start..pos)?;
    let clause = before.rsplit(['.', '!', '?', ';', '\n']).next()?;
    let folded = fold_lower_ru(clause);
    for &(anchor, kind, min_digits, word_bounded) in ANCHORS {
        if has_anchor(&folded, anchor, word_bounded) {
            return Some((kind, min_digits));
        }
    }
    None
}

fn has_anchor(folded: &str, anchor: &str, word_bounded: bool) -> bool {
    if !word_bounded {
        return folded.contains(anchor);
    }
    for (pos, _) in folded.match_indices(anchor) {
        let left_ok = folded
            .get(..pos)
            .and_then(|s| s.chars().next_back())
            .is_none_or(|c| !c.is_alphabetic());
        let right_ok = folded
            .get(pos + anchor.len()..)
            .and_then(|s| s.chars().next())
            .is_none_or(|c| !c.is_alphabetic());
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

fn extend_spoken_run(text: &str, first_end: usize, first: NumeralKind) -> (usize, usize, usize) {
    let mut kinds = vec![first];
    let mut last_numeral_end = first_end;
    let mut cur_end = first_end;
    let mut buf = [0u8; 32];
    while let Some((next_start, next_end)) = next_word(text, cur_end) {
        let Some(gap) = text.get(cur_end..next_start) else {
            break;
        };
        if !allowed_inner_gap(gap) {
            break;
        }
        let Some(slice) = text.get(next_start..next_end) else {
            break;
        };
        if slice.len() > 24 || slice.as_bytes().first().is_some_and(u8::is_ascii) {
            break;
        }
        let Some(folded) = fold_word_stack(slice, &mut buf) else {
            break;
        };
        if let Some(kind) = classify_numeral(folded) {
            kinds.push(kind);
            last_numeral_end = next_end;
            cur_end = next_end;
        } else if is_single_cyrillic_letter(folded) {
            cur_end = next_end;
        } else {
            break;
        }
    }
    (last_numeral_end, kinds.len(), spoken_digit_count(&kinds))
}

fn spoken_digit_count(kinds: &[NumeralKind]) -> usize {
    let mut digits = 0usize;
    let mut i = 0usize;
    while let Some(&k) = kinds.get(i) {
        match k {
            NumeralKind::Hundred => {
                digits += 3;
                i += 1;
                match kinds.get(i).copied() {
                    Some(NumeralKind::Ten) => {
                        i += 1;
                        if kinds.get(i).copied() == Some(NumeralKind::Unit) {
                            i += 1;
                        }
                    }
                    Some(NumeralKind::Teen | NumeralKind::Unit) => i += 1,
                    _ => {}
                }
            }
            NumeralKind::Ten => {
                digits += 2;
                i += 1;
                if kinds.get(i).copied() == Some(NumeralKind::Unit) {
                    i += 1;
                }
            }
            NumeralKind::Teen => {
                digits += 2;
                i += 1;
            }
            NumeralKind::Unit => {
                digits += 1;
                i += 1;
            }
            NumeralKind::Thousand => {
                if digits == 0 {
                    digits += 3;
                }
                i += 1;
            }
        }
    }
    digits
}

fn allowed_inner_gap(gap: &str) -> bool {
    gap.len() <= 6
        && gap
            .chars()
            .all(|c| c.is_whitespace() || matches!(c, ',' | '-' | '–' | '—' | ':'))
        && !gap.contains(['\n', '\r'])
}

fn classify_numeral(word: &str) -> Option<NumeralKind> {
    if UNITS.contains(&word) {
        Some(NumeralKind::Unit)
    } else if TEENS.contains(&word) {
        Some(NumeralKind::Teen)
    } else if TENS.contains(&word) {
        Some(NumeralKind::Ten)
    } else if HUNDREDS.contains(&word) {
        Some(NumeralKind::Hundred)
    } else if THOUSANDS.contains(&word) {
        Some(NumeralKind::Thousand)
    } else {
        None
    }
}

fn is_single_cyrillic_letter(word: &str) -> bool {
    let mut chars = word.chars();
    matches!((chars.next(), chars.next()), (Some(c), None) if ('а'..='я').contains(&c))
}
