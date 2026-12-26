//! Single-line public WHO ICD-10 / WHO ATC / RF Minzdrav medical catalog classification
//! (strictly fail-closed against patient, person, or multi-line PII).

use super::super::lexicon::{is_init_surname_or_name, is_short_asian_title};
use super::inn::is_dosage_table_substance_phrase;
use std::ops::Range;

const MEDICAL_PATIENT_OR_SECRET_CUES: &[&str] = &[
    "пациент", "больн", "врач:", "диагноз:", "диагноз ", "анамнез", "выписан", "поступил",
    "жалоб", "фио", "ф.и.о", "г.р.", "родилс", "снилс", "паспорт", "полис", "свид.",
    "свидетельств", "рождени", "№", "внутренний прайс", "себестоим", "марж", "скидк",
    "конфиденц", "nda", "дсп", "обнаружено у владельца", "обратился", "обратилась",
    "направлен", "назначен", "пришла", "пришел", "получил", "получила", "на осмотре", "рецепт",
];

const DRUG_UNITS: &[&str] = &["МЕ", "мг", "мкг", "мл", "г", "ЕД", "ед.", "шт"];

fn is_atc_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 5
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.get(1..3).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && b.get(3..5).is_some_and(|u| u.iter().all(u8::is_ascii_uppercase))
}

/// Detects a leading public WHO ATC (`A10AE`), RF Minzdrav nomenclature (`A05.10.008`, `B03.016.004`),
/// or WHO ICD-10 (`I12.0 - ...`, `E10.7 Инсулинзависимый...`) catalog code and returns the byte
/// offset immediately after it.
pub(crate) fn leading_medical_catalog_code_end(text: &str) -> Option<usize> {
    let trimmed = text.trim_start();
    let offset = text.len() - trimmed.len();
    let (token, rest) = trimmed.split_once(char::is_whitespace)?;
    let tail = rest.trim_start();
    let icd_tail_ok = tail
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '-' | '–' | '—') || ('А'..='Я').contains(&c) || c == 'Ё');
    let ok = is_atc_token(token)
        || is_minzdrav_nomenclature_token(token)
        || (is_icd10_token(token) && !token.starts_with('U') && icd_tail_ok);
    ok.then_some(offset + token.len())
}

/// Checks `^[ABАВ]\d{2}\.\d{2,3}\.\d{3}$` for RF Minzdrav medical service nomenclature codes.
pub(crate) fn is_minzdrav_nomenclature_token(tok: &str) -> bool {
    let mut chars = tok.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !matches!(first, 'A' | 'B' | 'А' | 'В') {
        return false;
    }
    let mut parts = chars.as_str().split('.');
    let (Some(p1), Some(p2), Some(p3), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    p1.len() == 2
        && (2..=3).contains(&p2.len())
        && p3.len() == 3
        && [p1, p2, p3]
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_digit()))
}

/// Checks `^[A-Z]\d{2}(?:\.\d{1,2})?$` for WHO ICD-10 catalog codes.
pub(crate) fn is_icd10_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    let head = b.len() >= 3
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.get(1..3).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    head && (b.len() == 3
        || (b.get(3) == Some(&b'.')
            && (5..=6).contains(&b.len())
            && b.get(4..).is_some_and(|d| d.iter().all(u8::is_ascii_digit))))
}

fn parse_nonzero_uint(tok: &str, max_digits: usize) -> Option<u32> {
    (!tok.is_empty()
        && tok.len() <= max_digits
        && !tok.starts_with('0')
        && tok.bytes().all(|b| b.is_ascii_digit()))
    .then(|| tok.parse::<u32>().ok())
    .flatten()
}

fn parse_exact_three_digits(tok: &str) -> Option<u32> {
    (tok.len() == 3 && tok.bytes().all(|b| b.is_ascii_digit()))
        .then(|| tok.parse::<u32>().ok())
        .flatten()
}

fn parse_thousands(hi: &str, lo: &str) -> Option<u32> {
    parse_nonzero_uint(hi, 3)
        .zip(parse_exact_three_digits(lo))
        .and_then(|(h, l)| h.checked_mul(1000)?.checked_add(l))
}

/// Validates exact 2-column dosage numeric tail `(ССД, СКД)` (`2..=4` tokens, `ssd <= skd`),
/// rejecting passports, cards, SNILS, INNs, phones, and unbounded digit groups.
fn is_valid_dosage_numeric_tail(nums: &[(usize, usize, &str)]) -> bool {
    let pair = match nums {
        [(_, _, a), (_, _, b)] => parse_nonzero_uint(a, 4).zip(parse_nonzero_uint(b, 4)),
        [(_, _, a), (_, _, b), (_, _, c)] => parse_nonzero_uint(a, 4).zip(parse_thousands(b, c)),
        [(_, _, a), (_, _, b), (_, _, c), (_, _, d)] => {
            parse_thousands(a, b).zip(parse_thousands(c, d))
        }
        _ => None,
    };
    pair.is_some_and(|(ssd, skd)| ssd <= skd)
}

fn is_minzdrav_freq(tok: &str) -> bool {
    tok == "1"
        || tok
            .strip_prefix("0,")
            .is_some_and(|d| (1..=6).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Locates the exact bounded Minzdrav service numeric tail from the right (`[freq, 1..999]`,
/// `[freq, 0,ddd]`, or `[freq, 1..9, ddd]` like `0,67 2 190`), rejecting arbitrary digit groups.
fn minzdrav_service_tail_start(words: &[&str]) -> Option<usize> {
    let n = words.len();
    if n >= 4
        && let Some(&[freq, hi, lo]) = words.get(n - 3..)
        && is_minzdrav_freq(freq)
        && parse_nonzero_uint(hi, 1).is_some()
        && parse_exact_three_digits(lo).is_some()
    {
        return Some(n - 3);
    }
    if n >= 3
        && let Some(&[freq, count]) = words.get(n - 2..)
        && is_minzdrav_freq(freq)
        && (parse_nonzero_uint(count, 3).is_some()
            || count.strip_prefix("0,").is_some_and(|d| {
                (1..=3).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit())
            }))
    {
        return Some(n - 2);
    }
    None
}

fn is_biochem_prefix_token(tok: &str) -> bool {
    let Some((left, right)) = tok.split_once('-') else {
        return false;
    };
    let num_tag = (1..=2).contains(&left.len())
        && left.bytes().all(|b| b.is_ascii_digit())
        && (1..=3).contains(&right.len())
        && right.bytes().all(|b| b.is_ascii_uppercase());
    let single_cap = left.chars().count() == 1
        && left.chars().all(char::is_uppercase)
        && right.chars().count() >= 4
        && right.chars().all(char::is_lowercase);
    num_tag || single_cap
}

fn is_footnote_marker(tok: &str) -> bool {
    tok.strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .is_some_and(|d| (1..=3).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

fn whitespace_word_spans(text: &str) -> Vec<(usize, usize, &str)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, ch) in text.char_indices().chain(std::iter::once((text.len(), ' '))) {
        if ch.is_whitespace() {
            if let Some(a) = start.take()
                && let Some(slice) = text.get(a..i)
            {
                out.push((a, i, slice));
            }
        } else {
            start.get_or_insert(i);
        }
    }
    out
}

/// Returns the UTF-8 byte span of ONLY the numeric/unit dosage tail (`0,066 мг 300 54 000`)
/// for a verified single-line pharmacological dosage-table row, failing closed on personal
/// names, non-substance capitalized heads, partial factor phrases, or patient/secret cues.
#[must_use]
pub(crate) fn minzdrav_drug_table_numeric_range(text: &str) -> Option<Range<usize>> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
        return None;
    }
    let low = trimmed.to_lowercase().replace('ё', "е");
    if MEDICAL_PATIENT_OR_SECRET_CUES.iter().any(|k| low.contains(k)) {
        return None;
    }
    let words = whitespace_word_spans(text);
    if words.len() < 4 {
        return None;
    }
    let &(_, _, first) = words.first()?;
    if !first.starts_with(|c: char| ('А'..='Я').contains(&c) || c == 'Ё')
        || is_short_asian_title(first)
    {
        return None;
    }
    let freq_pos = words.iter().position(|&(_, _, w)| {
        w.strip_prefix("0,")
            .is_some_and(|d| (1..=6).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
    })?;
    if freq_pos == 0 || freq_pos > 9 {
        return None;
    }
    // Additional capitalized words before the dose indicate a person name, not a dosage-table row.
    if words
        .get(1..freq_pos)
        .is_some_and(|mid| mid.iter().any(|&(_, _, w)| w.starts_with(char::is_uppercase)))
    {
        return None;
    }
    let head_words: Vec<&str> = words
        .get(..freq_pos)?
        .iter()
        .map(|&(_, _, w)| w)
        .collect();
    if !is_dosage_table_substance_phrase(&head_words) {
        return None;
    }
    let &(_, _, unit) = words.get(freq_pos + 1)?;
    if !DRUG_UNITS.contains(&unit) {
        return None;
    }
    let nums = words.get(freq_pos + 2..)?;
    if !is_valid_dosage_numeric_tail(nums) {
        return None;
    }
    let &(freq_start, _, _) = words.get(freq_pos)?;
    let &(_, last_end, _) = words.last()?;
    (freq_start < last_end).then_some(freq_start..last_end)
}

/// Returns the end byte offset in `text` of the verified leading substance phrase on the line
/// beginning at `line_start`, ONLY when that individual line is a verified dosage-table row.
#[must_use]
pub(crate) fn line_dosage_head_end(text: &str, line_start: usize) -> Option<usize> {
    let tail = text.get(line_start..)?;
    let line_len = tail.find('\n').unwrap_or(tail.len());
    let line = tail.get(..line_len)?.trim_end_matches('\r');
    let range = minzdrav_drug_table_numeric_range(line)?;
    Some(line_start + range.start)
}

/// Checks a verified single-line pharmacological dosage-table row (`Инсулин лизпро 0,047 МЕ 70 25 550`).
#[must_use]
pub(crate) fn is_minzdrav_drug_table_row(text: &str) -> bool {
    minzdrav_drug_table_numeric_range(text).is_some()
}

fn is_clean_catalog_heading(heading: &str) -> bool {
    let h = heading.trim().trim_end_matches([':', ';']).trim();
    if h.is_empty() || h.chars().any(char::is_numeric) || h.contains(['@', ':', ';']) {
        return false;
    }
    let words: Vec<&str> = h
        .split(|c: char| !c.is_alphabetic() && !matches!(c, '-' | '‑' | '–'))
        .filter(|w| !w.is_empty())
        .collect();
    let Some(&first) = words.first() else {
        return false;
    };
    if !first.starts_with(|c: char| ('А'..='Я').contains(&c) || c == 'Ё') || words.len() < 2 {
        return false;
    }
    // Reject any capitalized word inside the heading that looks like a personal name or surname.
    for (idx, &w) in words.iter().enumerate() {
        if w.starts_with(char::is_uppercase) {
            let low = w.to_lowercase().replace('ё', "е");
            if is_init_surname_or_name(&low) || is_short_asian_title(w) {
                return false;
            }
            if idx > 0 && !w.chars().all(char::is_uppercase) {
                return false;
            }
        }
    }
    true
}

fn is_valid_minzdrav_service_row(tail: &str) -> bool {
    let all_words: Vec<&str> = tail.split_whitespace().collect();
    let Some(split_at) = minzdrav_service_tail_start(&all_words) else {
        return false;
    };
    let Some(heading_words) = all_words.get(..split_at) else {
        return false;
    };
    let Some(&first) = heading_words.first() else {
        return false;
    };
    if !first.starts_with(|c: char| ('А'..='Я').contains(&c) || c == 'Ё') {
        return false;
    }
    let heading_ok = heading_words.iter().enumerate().all(|(idx, &w)| {
        if is_footnote_marker(w) || (idx > 0 && is_biochem_prefix_token(w)) {
            return true;
        }
        if w.chars().any(char::is_numeric) {
            return false;
        }
        let core = w.trim_matches(|c: char| !c.is_alphabetic() && !matches!(c, '-' | '‑' | '–'));
        if core.is_empty() || !core.starts_with(char::is_uppercase) {
            return true;
        }
        let wl = core.to_lowercase().replace('ё', "е");
        !is_init_surname_or_name(&wl)
            && !is_short_asian_title(core)
            && (idx == 0 || core.chars().all(char::is_uppercase))
    });
    heading_ok && (heading_words.len() >= 2 || first.chars().count() >= 7)
}

/// Returns `true` for a single-line public WHO ICD-10 definition, WHO ATC class header,
/// Minzdrav nomenclature service row, or Minzdrav drug dosing row with zero PII attribution.
#[must_use]
pub(crate) fn is_public_medical_catalog_line(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
        return false;
    }
    let low = trimmed.to_lowercase().replace('ё', "е");
    if MEDICAL_PATIENT_OR_SECRET_CUES.iter().any(|k| low.contains(k)) {
        return false;
    }
    if is_minzdrav_drug_table_row(trimmed) {
        return true;
    }
    let Some((code, rest)) = trimmed.split_once(char::is_whitespace) else {
        return false;
    };
    let tail = rest.trim_start();
    if is_icd10_token(code) && !code.starts_with('U') {
        let heading = tail.trim_start_matches(['-', '–', '—']).trim_start();
        return is_clean_catalog_heading(heading);
    }
    if is_atc_token(code) {
        return is_clean_catalog_heading(tail);
    }
    is_minzdrav_nomenclature_token(code) && is_valid_minzdrav_service_row(tail)
}
