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
        && b.get(1..3)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && b.get(3..5)
            .is_some_and(|u| u.iter().all(u8::is_ascii_uppercase))
}

fn scan_medical_and_icd_codes(text: &str, out: &mut Vec<SafeNumericSpan>) {
    let mut start: Option<usize> = None;
    for (i, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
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

const STANDARD_CODES: &[&str] = &[
    "ГОСТ",
    "СанПиН",
    "СНиП",
    "СП",
    "ОКВЭД",
    "ОКТМО",
    "ОКПД",
    "КНД",
];

fn scan_standard_codes(text: &str, pii_cue: bool, out: &mut Vec<SafeNumericSpan>) {
    for &code in STANDARD_CODES {
        if pii_cue && !matches!(code, "ГОСТ" | "СанПиН" | "ОКВЭД") {
            continue;
        }
        let mut cur = 0usize;
        while let Some(rel) = text.get(cur..).and_then(|s| s.find(code)) {
            let pos = cur + rel;
            if is_word_left(text, pos) {
                let mut p = pos + code.len();
                p += legal_scanners::skip_inline_ws(text.get(p..).unwrap_or(""));
                if let Some(ch) = text.get(p..).and_then(|s| s.chars().next())
                    && matches!(ch, 'Р' | 'P')
                {
                    p += ch.len_utf8();
                    p += legal_scanners::skip_inline_ws(text.get(p..).unwrap_or(""));
                }
                let body = text.get(p..).unwrap_or("");
                let raw_len: usize = body
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | '-'))
                    .map(char::len_utf8)
                    .sum();
                let trimmed = body.get(..raw_len).unwrap_or("").trim_end_matches('.');
                let blen = trimmed.len();
                if blen > 0
                    && is_word_right(body, blen)
                    && is_valid_standard_code_body(code, trimmed)
                {
                    out.push(SafeNumericSpan {
                        kind: SafeNumericKind::RegulatoryReference,
                        range: pos..p + blen,
                    });
                }
            }
            cur = pos + code.len();
        }
    }
}

fn is_valid_standard_code_body(code: &str, body: &str) -> bool {
    if body.is_empty() || body.len() > 18 {
        return false;
    }
    if code == "КНД" {
        return body.len() == 7 && body.bytes().all(|b| b.is_ascii_digit());
    }
    let (main, year) = match body.split_once('-') {
        Some((m, y)) => (m, Some(y)),
        None => (body, None),
    };
    if let Some(y) = year
        && (!matches!(y.len(), 2 | 4) || !y.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let mut segs = 0usize;
    for seg in main.split('.') {
        if !(1..=5).contains(&seg.len()) || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        segs += 1;
    }
    (1..=4).contains(&segs)
}

/// Extracts typed safe public numeric spans from `text`, failing closed on patient/PII/address cues.
#[must_use]
pub fn safe_numeric_spans(text: &str) -> Vec<SafeNumericSpan> {
    let pii_cue = has_patient_or_pii_cue(text);
    let mut out = Vec::new();
    legal_scanners::scan_federal_law(text, &mut out);
    scan_standard_codes(text, pii_cue, &mut out);
    legal_scanners::scan_article_clauses(text, pii_cue, &mut out);
    if !pii_cue {
        scan_medical_and_icd_codes(text, &mut out);
        legal_scanners::scan_template_and_form_rules(text, &mut out);
        scan_leading_clause_number(text, &mut out);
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

/// Scans leading outline/clause numbering (`10.2.`, `3.4.1.`, `21) - 22)`).
fn scan_leading_clause_number(text: &str, out: &mut Vec<SafeNumericSpan>) {
    let ws = legal_scanners::skip_inline_ws(text);
    let rest = text.get(ws..).unwrap_or("");
    let Some(first_end) = parse_outline_num(rest) else {
        return;
    };
    let mut end = ws + first_end;
    let tail = text.get(end..).unwrap_or("");
    let w1 = legal_scanners::skip_inline_ws(tail);
    if let Some(after_dash) = tail.get(w1..).and_then(|s| s.strip_prefix('-')) {
        let w2 = legal_scanners::skip_inline_ws(after_dash);
        if let Some(second_end) = parse_outline_num(after_dash.get(w2..).unwrap_or("")) {
            end += w1 + 1 + w2 + second_end;
        }
    }
    out.push(SafeNumericSpan {
        kind: SafeNumericKind::LeadingClauseNumber,
        range: 0..end,
    });
}

fn parse_outline_num(s: &str) -> Option<usize> {
    let mut p = 0usize;
    let mut groups = 0usize;
    while groups < 4 {
        let seg = s.get(p..).unwrap_or("");
        if seg.starts_with('0') {
            return None;
        }
        let d = seg.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=3).contains(&d) {
            return None;
        }
        p += d;
        groups += 1;
        if s.as_bytes().get(p) == Some(&b'.')
            && s.as_bytes().get(p + 1).is_some_and(u8::is_ascii_digit)
        {
            p += 1;
        } else {
            break;
        }
    }
    if matches!(s.as_bytes().get(p), Some(b'.' | b')')) {
        Some(p + 1)
    } else {
        None
    }
}

/// Returns `true` when `text[start..]` starts with an unambiguous `<1..4 digits>-ФЗ` law number.
pub(super) fn starts_with_fz_number(tail: &str) -> bool {
    let d = tail.bytes().take_while(u8::is_ascii_digit).count();
    (1..=4).contains(&d)
        && tail
            .get(d..)
            .is_some_and(|r| r.starts_with("-ФЗ") && is_word_right(r, "-ФЗ".len()))
}
