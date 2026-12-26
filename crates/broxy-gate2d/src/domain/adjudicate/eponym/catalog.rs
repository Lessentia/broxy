//! Single-line public WHO ICD-10 / WHO ATC / RF Minzdrav medical catalog classification
//! (strictly fail-closed against patient, person, or multi-line PII).

use super::super::lexicon::{is_init_surname_or_name, is_short_asian_title};

const MEDICAL_PATIENT_OR_SECRET_CUES: &[&str] = &[
    "пациент",
    "больн",
    "врач:",
    "диагноз:",
    "диагноз ",
    "анамнез",
    "выписан",
    "поступил",
    "жалоб",
    "фио",
    "ф.и.о",
    "г.р.",
    "родилс",
    "снилс",
    "паспорт",
    "полис",
    "свид.",
    "свидетельств",
    "рождени",
    "№",
    "внутренний прайс",
    "себестоим",
    "марж",
    "скидк",
    "конфиденц",
    "nda",
    "дсп",
    "обнаружено у владельца",
    "обратился",
    "обратилась",
    "направлен",
    "назначен",
    "пришла",
    "пришел",
    "получил",
    "получила",
    "на осмотре",
    "рецепт",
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

fn has_minzdrav_freq_tail(tail: &str) -> bool {
    let words: Vec<&str> = tail.split_whitespace().collect();
    let Some((&last, before_last)) = words.split_last() else {
        return false;
    };
    if !last.bytes().all(|b| b.is_ascii_digit()) || last.is_empty() || last.len() > 4 {
        return false;
    }
    let is_freq = |tok: &str| {
        tok.strip_prefix("0,")
            .is_some_and(|d| (1..=6).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
            || ((1..=2).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_digit()))
    };
    before_last.last().is_some_and(|&t| is_freq(t))
        || before_last
            .len()
            .checked_sub(2)
            .and_then(|i| before_last.get(i))
            .is_some_and(|&t| is_freq(t))
}

/// Checks a pure single-line Minzdrav drug dosage table row (`Инсулин лизпро 0,047 МЕ 70 25 550`).
#[must_use]
pub(crate) fn is_minzdrav_drug_table_row(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
        return false;
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.len() < 4 {
        return false;
    }
    let Some(first) = words.first() else {
        return false;
    };
    if !first.starts_with(|c: char| ('А'..='Я').contains(&c) || c == 'Ё') {
        return false;
    }
    let Some(freq_pos) = words.iter().position(|w| {
        w.strip_prefix("0,")
            .is_some_and(|d| (1..=6).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
    }) else {
        return false;
    };
    if freq_pos == 0 || freq_pos > 9 {
        return false;
    }
    // Additional capitalized words before the dose indicate a person name, not an INN drug row.
    if words
        .get(1..freq_pos)
        .is_some_and(|mid| mid.iter().any(|w| w.starts_with(char::is_uppercase)))
    {
        return false;
    }
    let Some(&unit) = words.get(freq_pos + 1) else {
        return false;
    };
    if !DRUG_UNITS.contains(&unit) {
        return false;
    }
    let nums = words.get(freq_pos + 2..).unwrap_or(&[]);
    !nums.is_empty() && nums.iter().all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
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
    if is_minzdrav_nomenclature_token(code) && has_minzdrav_freq_tail(tail) {
        let heading_words: Vec<&str> = tail
            .split_whitespace()
            .take_while(|w| !w.starts_with(|c: char| c.is_ascii_digit()))
            .collect();
        let Some(first) = heading_words.first() else {
            return false;
        };
        if !first.starts_with(|c: char| ('А'..='Я').contains(&c) || c == 'Ё') {
            return false;
        }
        return heading_words.len() >= 2 || first.chars().count() >= 7;
    }
    false
}
