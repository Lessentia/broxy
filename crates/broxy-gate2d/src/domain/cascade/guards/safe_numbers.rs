//! Typed safe public numeric spans for `cascade::guards` (strictly fail-closed against PII cues).

mod clinical_scanners;
mod legal_scanners;

use crate::domain::adjudicate::{
    is_icd10_token, is_minzdrav_nomenclature_token, minzdrav_drug_table_numeric_range,
};
use std::ops::Range;

/// Explicit non-PII public numeric category permitted past the fast-exit digit guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafeNumericKind {
    MedicalCatalogCode,
    Icd10Code,
    FederalLawCitation,
    RegulatoryReference,
    TemplateOrFormRule,
    LeadingClauseNumber,
    CalendarYear,
    BslEpochDate,
    ClinicalReferenceValue,
}

/// One typed safe numeric UTF-8 byte interval in the input text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeNumericSpan {
    pub kind: SafeNumericKind,
    pub range: Range<usize>,
}

const PII_OR_PATIENT_CUES: &[&str] = &[
    "пациент",
    "диагноз:",
    "диагноз ",
    "анамнез",
    "выписан",
    "поступил",
    "жалоб",
    "карта №",
    "полис",
    "снилс",
    "паспорт",
    "родилс",
    "г.р.",
    "прожива",
    "прописан",
    "дом ",
    "тел.",
    "телефон",
    "cvv",
    "cvc",
    "парол",
    "токен",
    "секрет",
    "nda",
    "дсп",
    "скидк",
    "марж",
    "себестоим",
    "спеццен",
    "возврат ",
    "инн",
    "огрн",
    "кпп",
    "бик",
    "р/с",
    "к/с",
    "счет",
    "счёт",
    "карт",
    "серия",
    "код подтвержд",
    "обнаружено у владельца",
];

fn has_word_bounded_marker(low: &str, marker: &str) -> bool {
    let mut cur = 0usize;
    while let Some(rel) = low.get(cur..).and_then(|s| s.find(marker)) {
        let pos = cur + rel;
        let left_ok = pos == 0
            || low
                .get(..pos)
                .and_then(|s| s.chars().next_back())
                .is_some_and(|c| !c.is_alphabetic() && c != '.');
        if left_ok {
            return true;
        }
        cur = low.ceil_char_boundary(pos + 1);
    }
    false
}

fn has_word_bounded_token(low: &str, token: &str) -> bool {
    let mut cur = 0usize;
    while let Some(rel) = low.get(cur..).and_then(|s| s.find(token)) {
        let pos = cur + rel;
        let left_ok = pos == 0
            || low
                .get(..pos)
                .and_then(|s| s.chars().next_back())
                .is_some_and(|c| !c.is_alphabetic());
        let right_ok = low
            .get(pos + token.len()..)
            .and_then(|s| s.chars().next())
            .is_none_or(|c| !c.is_alphabetic());
        if left_ok && right_ok {
            return true;
        }
        cur = low.ceil_char_boundary(pos + 1);
    }
    false
}

fn has_patient_or_pii_cue(text: &str) -> bool {
    let low = text.to_lowercase().replace('ё', "е");
    PII_OR_PATIENT_CUES.iter().any(|k| low.contains(k))
        || has_word_bounded_token(&low, "пин")
        || has_word_bounded_marker(&low, "д.")
        || has_word_bounded_marker(&low, "кв.")
}

pub(super) fn is_word_left(text: &str, pos: usize) -> bool {
    pos == 0
        || text
            .get(..pos)
            .and_then(|s| s.chars().next_back())
            .is_some_and(|c| !c.is_alphanumeric() && c != '_')
}

pub(super) fn is_word_right(text: &str, pos: usize) -> bool {
    text.get(pos..)
        .and_then(|s| s.chars().next())
        .is_none_or(|c| !c.is_alphanumeric() && c != '_')
}

fn is_atc_code(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 5
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.get(1..3).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && b.get(3..5).is_some_and(|u| u.iter().all(u8::is_ascii_uppercase))
}

fn scan_medical_and_icd_codes(text: &str, out: &mut Vec<SafeNumericSpan>) {
    let mut start: Option<usize> = None;
    for (i, ch) in text.char_indices().chain(std::iter::once((text.len(), ' '))) {
        if ch.is_alphanumeric() || (start.is_some() && ch == '.') {
            start.get_or_insert(i);
            continue;
        }
        if let Some(a) = start.take()
            && let Some(raw) = text.get(a..i)
        {
            let trimmed = raw.trim_end_matches('.');
            let end = a + trimmed.len();
            if is_atc_code(trimmed) || is_minzdrav_nomenclature_token(trimmed) {
                out.push(SafeNumericSpan {
                    kind: SafeNumericKind::MedicalCatalogCode,
                    range: a..end,
                });
            } else if is_icd10_token(trimmed) && !trimmed.starts_with('U') {
                out.push(SafeNumericSpan {
                    kind: SafeNumericKind::Icd10Code,
                    range: a..end,
                });
            }
        }
    }
}

/// Extracts typed safe public numeric spans from `text`, failing closed on patient/PII/address cues.
#[must_use]
pub fn safe_numeric_spans(text: &str) -> Vec<SafeNumericSpan> {
    let pii_cue = has_patient_or_pii_cue(text);
    let mut out = Vec::new();
    legal_scanners::scan_federal_law(text, &mut out);
    legal_scanners::scan_regulatory_refs(text, pii_cue, &mut out);
    if !pii_cue {
        scan_medical_and_icd_codes(text, &mut out);
        legal_scanners::scan_template_and_form_rules(text, &mut out);
        legal_scanners::scan_leading_clause_number(text, &mut out);
        clinical_scanners::scan_years_epochs_and_clinical(text, &mut out);
        if let Some(range) = minzdrav_drug_table_numeric_range(text) {
            out.push(SafeNumericSpan {
                kind: SafeNumericKind::ClinicalReferenceValue,
                range,
            });
        }
    }
    out.sort_unstable_by_key(|s| s.range.start);
    out
}

/// Returns `true` when `text[start..]` starts with an unambiguous `<1..4 digits>-ФЗ` law number.
pub(super) fn starts_with_fz_number(tail: &str) -> bool {
    let d = tail.bytes().take_while(u8::is_ascii_digit).count();
    (1..=4).contains(&d)
        && tail.get(d..).is_some_and(|r| {
            r.starts_with("-ФЗ") && is_word_right(r, "-ФЗ".len())
        })
}
