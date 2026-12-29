//! Deterministic structural guards for Conformal Risk-Controlled early-exit cascade.

mod code_guard;
mod safe_numbers;

pub(crate) use code_guard::has_high_entropy_ascii_token;
pub use code_guard::has_suspicious_code_text_token;
pub use safe_numbers::{SafeNumericKind, SafeNumericSpan, safe_numeric_spans};

use super::super::adjudicate::{
    Genre, at_sentence_start, is_init_surname_or_name, is_non_name_sentence_starter,
    is_non_person_cap, is_short_asian_caps, minzdrav_drug_table_numeric_range,
};
use std::ops::Range;

fn merged_excluded_ranges(text: &str) -> Vec<Range<usize>> {
    let mut ranges = if text.contains(['@', '{', '<']) {
        broxy_proxy::domain::gate2_proto::armored_ranges(text)
    } else {
        Vec::new()
    };
    ranges.extend(safe_numeric_spans(text).into_iter().map(|s| s.range));
    ranges.sort_unstable_by_key(|r| r.start);
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = merged.last_mut()
            && r.start <= last.end
        {
            last.end = last.end.max(r.end);
        } else {
            merged.push(r);
        }
    }
    merged
}

/// Detects unmasked numeric IDs, CVC/PIN/INN/SNILS runs, date/grouped numeric codes,
/// or percentage/address numbers outside armored lock ranges and typed safe public numbers.
#[must_use]
pub fn has_unmasked_digit_sequence(text: &str) -> bool {
    let locked = merged_excluded_ranges(text);
    let mut group_digits = 0usize;
    let mut group_runs = 0usize;
    let mut run_start: Option<usize> = None;
    let mut run_len = 0usize;
    for (idx, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        let in_lock = locked.iter().any(|r| r.start <= idx && idx < r.end);
        if !in_lock && ch.is_numeric() {
            if run_start.is_none() {
                run_start = Some(idx);
            }
            run_len += 1;
            if run_len >= 3 {
                return true;
            }
            continue;
        }
        if let Some(start) = run_start.take() {
            if has_sensitive_digit_context(text, start, idx) {
                return true;
            }
            group_digits += run_len;
            group_runs += 1;
            if group_runs >= 2 && group_digits >= 4 {
                return true;
            }
            run_len = 0;
        }
        if !in_lock
            && matches!(
                ch,
                '-' | '‑' | '–' | '.' | '/' | ':' | ' ' | '\t' | '\u{a0}'
            )
            && group_runs > 0
        {
            continue;
        }
        group_digits = 0;
        group_runs = 0;
    }
    false
}

fn has_sensitive_digit_context(text: &str, start: usize, end: usize) -> bool {
    if text
        .get(end..)
        .is_some_and(|rest| rest.trim_start().starts_with('%'))
    {
        return true;
    }
    let Some(prefix) = text.get(..start) else {
        return false;
    };
    let trimmed = prefix.trim_end();
    if trimmed.ends_with('№') {
        if text
            .get(start..)
            .is_some_and(safe_numbers::starts_with_fz_number)
        {
            return false;
        }
        return true;
    }
    let low = trimmed.to_lowercase().replace('ё', "е");
    [
        "д.",
        "кв.",
        "корп.",
        "стр.",
        "каб.",
        "оф.",
        "д",
        "кв",
        "корп",
        "стр",
        "каб",
        "оф",
        "дом",
        "подъезд",
        "cvc",
        "cvv",
        "пин",
    ]
    .iter()
    .any(|marker| {
        low.strip_suffix(marker)
            .is_some_and(|head| head.is_empty() || head.ends_with(|c: char| !c.is_alphabetic()))
    })
}

/// Closed-world fast-exit guard for sentence-initial capitalized words and mid-sentence
/// Latin title-case words that `Priors::assess` intentionally leaves unflagged to avoid FP.
#[must_use]
pub fn has_unvetted_initial_cap(text: &str, genre: Genre) -> bool {
    if genre == Genre::Code {
        return false;
    }
    let locked = merged_excluded_ranges(text);
    let inn_head_end = minzdrav_drug_table_numeric_range(text).map(|r| r.start);
    let mut start: Option<usize> = None;
    for (idx, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if ch.is_alphabetic() || (start.is_some() && matches!(ch, '-' | '‑' | '–')) {
            start.get_or_insert(idx);
            continue;
        }
        let Some(a) = start.take() else {
            continue;
        };
        if locked.iter().any(|r| r.start < idx && a < r.end) {
            continue;
        }
        let Some(word) = text.get(a..idx) else {
            continue;
        };
        if word.chars().count() < 2 || !word.starts_with(char::is_uppercase) {
            continue;
        }
        let all_caps = word.chars().all(char::is_uppercase);
        if all_caps && word.chars().count() <= 4 {
            if is_short_asian_caps(word) {
                return true;
            }
            continue;
        }
        if at_sentence_start(text, a) {
            if inn_head_end.is_some_and(|end| idx <= end) {
                continue;
            }
            if !is_vetted_cascade_starter(word) {
                return true;
            }
        } else if word.is_ascii() && !all_caps && word.chars().skip(1).all(char::is_lowercase) {
            return true;
        }
    }
    false
}

fn is_vetted_cascade_starter(word: &str) -> bool {
    if is_non_name_sentence_starter(word) || is_non_person_cap(word) {
        return true;
    }
    let low = word.to_lowercase().replace('ё', "е");
    let chars = low.chars().count();
    if chars >= 8
        && [
            "ельную",
            "ивную",
            "овую",
            "скую",
            "ческую",
            "нную",
            "чную",
            "ских",
            "ским",
            "ское",
            "ские",
        ]
        .iter()
        .any(|suf| low.ends_with(suf))
    {
        return true;
    }
    let surname_sky = ["овский", "евский", "инский", "овская", "евская", "инская"]
        .iter()
        .any(|s| low.ends_with(s));
    chars >= 7
        && !is_init_surname_or_name(&low)
        && !surname_sky
        && [
            "ание",
            "ение",
            "ость",
            "ство",
            "ический",
            "ическая",
            "ическое",
            "ические",
            "альный",
            "альная",
            "альное",
            "альные",
            "онный",
            "онная",
            "онное",
            "онные",
            "ивный",
            "ивная",
            "ивное",
            "ивные",
            "овый",
            "овая",
            "овое",
            "овые",
            "ский",
            "ская",
            "ское",
            "ские",
            "тель",
            "теля",
        ]
        .iter()
        .any(|suf| low.ends_with(suf))
}
