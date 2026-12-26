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
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let (token, rest) = (parts.next()?, parts.next()?);
    let tail = rest.trim_start();
    let icd_tail_ok = tail.chars().next().is_some_and(|c| {
        matches!(c, '-' | '–' | '—') || ('А'..='Я').contains(&c) || c == 'Ё'
    });
    let is_icd = is_icd10_token(token) && !token.starts_with('U') && icd_tail_ok;
    if is_atc_token(token) || is_minzdrav_nomenclature_token(token) || is_icd {
        Some(offset + token.len())
    } else {
        None
    }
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
    let rest = chars.as_str();
    let mut parts = rest.split('.');
    let (Some(p1), Some(p2), Some(p3), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    p1.len() == 2
        && p1.bytes().all(|b| b.is_ascii_digit())
        && (2..=3).contains(&p2.len())
        && p2.bytes().all(|b| b.is_ascii_digit())
        && p3.len() == 3
        && p3.bytes().all(|b| b.is_ascii_digit())
}

/// Checks `^[A-Z]\d{2}(?:\.\d{1,2})?$` for WHO ICD-10 catalog codes.
pub(crate) fn is_icd10_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    if b.len() < 3 || !b.first().is_some_and(u8::is_ascii_uppercase) {
        return false;
    }
    if !b.get(1..3).is_some_and(|d| d.iter().all(u8::is_ascii_digit)) {
        return false;
    }
    if b.len() == 3 {
        return true;
    }
    b.get(3) == Some(&b'.')
        && (5..=6).contains(&b.len())
        && b.get(4..).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
}

fn parse_nonzero_uint(tok: &str, max_digits: usize) -> Option<u32> {
    if tok.is_empty()
        || tok.len() > max_digits
        || tok.starts_with('0')
        || !tok.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    tok.parse::<u32>().ok()
}

fn parse_exact_three_digits(tok: &str) -> Option<u32> {
    if tok.len() == 3 && tok.bytes().all(|b| b.is_ascii_digit()) {
        tok.parse::<u32>().ok()
    } else {
        None
    }
}

/// Validates exact 2-column dosage numeric tail `(ССД, СКД)` (`2..=4` tokens, `ssd <= skd`),
/// rejecting passports, cards, SNILS, INNs, phones, and unbounded digit groups.
fn is_valid_dosage_numeric_tail(nums: &[(usize, usize, &str)]) -> bool {
    let pair = if let [(_, _, a), (_, _, b)] = nums {
        parse_nonzero_uint(a, 4).zip(parse_nonzero_uint(b, 4))
    } else if let [(_, _, a), (_, _, b), (_, _, c)] = nums {
        let skd = parse_nonzero_uint(b, 3)
            .zip(parse_exact_three_digits(c))
            .and_then(|(hi, lo)| hi.checked_mul(1000)?.checked_add(lo));
        parse_nonzero_uint(a, 4).zip(skd)
    } else if let [(_, _, a), (_, _, b), (_, _, c), (_, _, d)] = nums {
        let ssd = parse_nonzero_uint(a, 3)
            .zip(parse_exact_three_digits(b))
            .and_then(|(hi, lo)| hi.checked_mul(1000)?.checked_add(lo));
        let skd = parse_nonzero_uint(c, 3)
            .zip(parse_exact_three_digits(d))
            .and_then(|(hi, lo)| hi.checked_mul(1000)?.checked_add(lo));
        ssd.zip(skd)
    } else {
        None
    };
    pair.is_some_and(|(ssd, skd)| ssd <= skd)
}

/// Validates the exact 2-token Minzdrav nomenclature tail `[freq, count]` (`0,xxxxxx 1` or `1 1`),
/// rejecting any injected digit groups or personal names between heading and tail.
fn is_valid_minzdrav_service_tail(tail_words: &[&str]) -> bool {
    let [freq, count] = tail_words else {
        return false;
    };
    let freq_ok = freq
        .strip_prefix("0,")
        .is_some_and(|d| (1..=6).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
        || *freq == "1";
    let count_ok = parse_nonzero_uint(count, 2).is_some()
        || count
            .strip_prefix("0,")
            .is_some_and(|d| (1..=3).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()));
    freq_ok && count_ok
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
    let h = heading.trim();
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
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let (Some(code), Some(rest)) = (parts.next(), parts.next()) else {
        return false;
    };
    let tail = rest.trim_start();
    if is_icd10_token(code) && !code.starts_with('U') {
        let heading = tail
            .strip_prefix('-')
            .or_else(|| tail.strip_prefix('–'))
            .or_else(|| tail.strip_prefix('—'))
            .map_or(tail, str::trim_start);
        return is_clean_catalog_heading(heading);
    }
    if is_atc_token(code) {
        return is_clean_catalog_heading(tail);
    }
    if is_minzdrav_nomenclature_token(code) {
        let all_words: Vec<&str> = tail.split_whitespace().collect();
        let split_at = all_words
            .iter()
            .position(|w| w.starts_with(|c: char| c.is_ascii_digit()))
            .unwrap_or(all_words.len());
        let (Some(heading_words), Some(num_tail)) =
            (all_words.get(..split_at), all_words.get(split_at..))
        else {
            return false;
        };
        if !is_valid_minzdrav_service_tail(num_tail) {
            return false;
        }
        let Some(&first) = heading_words.first() else {
            return false;
        };
        if !first.starts_with(|c: char| ('А'..='Я').contains(&c) || c == 'Ё') {
            return false;
        }
        let no_names = heading_words.iter().enumerate().all(|(idx, &w)| {
            let core = w.trim_matches(|c: char| !c.is_alphabetic() && !matches!(c, '-' | '‑' | '–'));
            if core.is_empty() || !core.starts_with(char::is_uppercase) {
                return true;
            }
            let wl = core.to_lowercase().replace('ё', "е");
            !is_init_surname_or_name(&wl)
                && !is_short_asian_title(core)
                && (idx == 0 || core.chars().all(char::is_uppercase))
        });
        return no_names && (heading_words.len() >= 2 || first.chars().count() >= 7);
    }
    false
}
