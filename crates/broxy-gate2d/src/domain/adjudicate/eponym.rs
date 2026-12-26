//! Fail-closed verification of standalone public hodonyms, eponyms, republic administrative
//! toponyms, and empty form headers (152-FZ approved policy: safe ONLY without house numbers or natural persons).

mod catalog;
mod checks;
mod forms;
mod inn;
mod rural;
mod spans;

pub(crate) use catalog::{
    is_icd10_token, is_minzdrav_drug_table_row, is_minzdrav_nomenclature_token,
    is_public_medical_catalog_line, leading_medical_catalog_code_end, line_dosage_head_end,
    minzdrav_drug_table_numeric_range,
};
pub(crate) use checks::{
    has_concrete_house_or_postal, has_private_residence_cue, is_admin_toponym_modifier,
    is_admin_unit_noun,
};
pub use forms::is_empty_form_or_null_header;
pub(crate) use forms::is_verified_form_column_header;
pub use spans::find_public_place_spans;
pub(crate) use spans::blank_public_place_spans;

use super::{
    super::{
        cascade::{has_high_entropy_ascii_token, has_unmasked_digit_sequence},
        wire::{Hit, Kind},
    },
    docs::has_ru_identity_document,
    lexicon::{
        at_sentence_start, is_geo_non_person, is_init_surname_or_name,
        is_non_name_sentence_starter, is_non_person_cap,
    },
    residual::named,
};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use std::ops::Range;

/// Kind of standalone public geographic or eponymous phrase verified safe without a natural person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicPlaceKind {
    Hodonym,
    Eponym,
    AdminToponym,
}

/// UTF-8 byte span of a standalone public hodonym, eponym, or administrative toponym.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicPlaceSpan {
    pub kind: PublicPlaceKind,
    pub range: Range<usize>,
}

pub(super) const REPUBLIC_ABBREVS: &[&str] = &[
    "РС", "Я", "РСО", "КЧР", "КБР", "РД", "ЧР", "РТ", "РБ", "РИ",
];

const PLACE_CONNECTORS: &[&str] = &[
    "в", "во", "на", "по", "у", "из", "от", "до", "и", "г", "ул", "пр", "пр-т", "пл", "пер",
    "б-р", "наб", "им", "имени", "улица", "проспект", "бульвар", "переулок", "площадь",
    "набережная", "шоссе", "проезд", "памятник", "район", "округ", "область", "край",
    "республика", "город", "города", "городе",
];

#[derive(Clone, Copy)]
pub(super) struct WordTok {
    pub(super) start: usize,
    pub(super) end: usize,
}

impl WordTok {
    pub(super) fn raw(self, text: &str) -> &str {
        text.get(self.start..self.end).unwrap_or("")
    }
}

pub(super) fn tokenize_words(text: &str) -> Vec<WordTok> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, ch) in text.char_indices().chain(std::iter::once((text.len(), ' '))) {
        if ch.is_alphabetic() || (start.is_some() && matches!(ch, '-' | '‑' | '–')) {
            start.get_or_insert(i);
            continue;
        }
        if ch == '.'
            && let Some(a) = start.take()
            && text.get(a..i + 1).is_some()
        {
            out.push(WordTok {
                start: a,
                end: i + 1,
            });
            continue;
        }
        if let Some(a) = start.take()
            && text.get(a..i).is_some()
        {
            out.push(WordTok { start: a, end: i });
        }
    }
    out
}

pub(super) fn fold_ru(s: &str) -> String {
    s.to_lowercase().replace('ё', "е")
}

pub(super) fn is_cap_name_word(raw: &str) -> bool {
    let core = raw.trim_end_matches('.');
    let mut chars = core.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_uppercase()
        && core.chars().count() >= 2
        && core
            .chars()
            .all(|c| c.is_alphabetic() || matches!(c, '-' | '‑' | '–'))
}

pub(super) fn is_initial_tok(raw: &str) -> bool {
    let mut chars = raw.chars();
    matches!(
        (chars.next(), chars.next(), chars.next()),
        (Some(c), Some('.'), None) if c.is_uppercase()
    )
}

pub(super) fn gap_has_break(text: &str, a: usize, b: usize) -> bool {
    text.get(a..b)
        .is_none_or(|g| !g.chars().all(|c| matches!(c, ' ' | '\t' | '\u{a0}')))
}

fn has_tabular_delimiters(text: &str) -> bool {
    text.bytes().filter(|&b| b == b';').count() >= 2
        || text.bytes().filter(|&b| b == b'|').count() >= 2
}

fn has_initials_pair(text: &str) -> bool {
    let toks = tokenize_words(text);
    toks.windows(2)
        .any(|w| matches!(w, [a, b] if is_initial_tok(a.raw(text)) && is_initial_tok(b.raw(text))))
}

fn is_place_connector(word: &str) -> bool {
    let low = fold_ru(word.trim_end_matches('.'));
    PLACE_CONNECTORS.contains(&low.as_str()) || is_admin_unit_noun(&low)
}

fn hit_covered_by_places(text: &str, hit: &Hit, places: &[PublicPlaceSpan]) -> bool {
    if hit.kind == Kind::CommercialSecret {
        return false;
    }
    if hit.kind == Kind::Patient {
        let trimmed = hit.substring.trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        let mut matched_any = false;
        for (pos, _) in text.match_indices(&hit.substring) {
            matched_any = true;
            let end = pos + trimmed.len();
            if !places.iter().any(|p| {
                spans::is_fixed_scientific_span(text, p)
                    && p.range.start <= pos
                    && end <= p.range.end
            }) {
                return false;
            }
        }
        return matched_any;
    }
    let person_like = matches!(hit.kind, Kind::Person | Kind::Employee);
    let mut matched_any = false;
    for (pos, _) in text.match_indices(&hit.substring) {
        matched_any = true;
        for tok in tokenize_words(&hit.substring) {
            let wa = pos + tok.start;
            let raw = tok.raw(&hit.substring);
            let wb = pos
                + if raw.ends_with('.') {
                    tok.end.saturating_sub(1)
                } else {
                    tok.end
                };
            if places.iter().any(|p| p.range.start <= wa && wb <= p.range.end) {
                continue;
            }
            let word = raw.trim_end_matches('.');
            if is_place_connector(word) {
                continue;
            }
            if !word.starts_with(char::is_uppercase) {
                if person_like {
                    return false;
                }
                continue;
            }
            let low = fold_ru(word);
            if at_sentence_start(text, wa) && !is_init_surname_or_name(&low) && !person_like {
                continue;
            }
            if is_non_person_cap(word)
                || is_non_name_sentence_starter(word)
                || REPUBLIC_ABBREVS.contains(&word)
            {
                continue;
            }
            return false;
        }
    }
    matched_any
}

fn is_standalone_macro_geo_doc(text: &str, hits: &[Hit]) -> bool {
    let mut has_geo = false;
    for tok in tokenize_words(text) {
        let word = tok.raw(text).trim_end_matches('.');
        let low = fold_ru(word);
        if (is_geo_non_person(&low) && !is_admin_unit_noun(&low))
            || REPUBLIC_ABBREVS.contains(&word)
        {
            has_geo = true;
            continue;
        }
        if word.starts_with(char::is_uppercase) {
            if at_sentence_start(text, tok.start) && !is_init_surname_or_name(&low) {
                continue;
            }
            if !is_non_person_cap(word) {
                return false;
            }
        }
    }
    if !has_geo {
        return false;
    }
    hits.iter().all(|h| {
        h.kind == Kind::Address
            && tokenize_words(&h.substring).iter().all(|t| {
                let w = t.raw(&h.substring).trim_end_matches('.');
                is_place_connector(w)
                    || is_non_person_cap(w)
                    || is_non_name_sentence_starter(w)
                    || REPUBLIC_ABBREVS.contains(&w)
            })
    })
}

fn is_singular_past_verb(word: &str) -> bool {
    if word.chars().count() < 4 || !word.chars().all(|c| ('а'..='я').contains(&c) || c == 'ё') {
        return false;
    }
    let low = fold_ru(word);
    if matches!(
        low.as_str(),
        "зала" | "отдела" | "вокзала" | "филиала" | "квартала" | "канала" | "портала"
            | "терминала" | "журнала" | "сигнала" | "материала" | "интервала" | "персонала"
            | "раздела" | "пробела" | "предела" | "тела" | "дела" | "села" | "узла" | "числа"
            | "крыла" | "русла" | "масла" | "кресла" | "зеркала" | "правила" | "начала"
    ) {
        return false;
    }
    ["ал", "ала", "ел", "ела", "ил", "ила", "ял", "яла", "ул", "ула", "ыл", "ыла", "шла", "шел"]
        .iter()
        .any(|suf| low.ends_with(suf))
}

/// Symmetrically inspects non-place clauses on both sides of real `places` byte ranges
/// (never searching for literal placeholder text) for an unvetted capitalized subject paired
/// with a singular active past verb (`Дзуццати пришёл.`), while allowing ordinary
/// infrastructure/state clauses (`Остановка открыта.`).
pub(crate) fn has_adjacent_clause_person_subject(text: &str, places: &[PublicPlaceSpan]) -> bool {
    super::boundaries(text)
        .as_chunks::<2>()
        .0
        .iter()
        .any(|&[a, b]| {
            if places.iter().any(|p| p.range.start < b && a < p.range.end) {
                return false;
            }
            let Some(clause) = text.get(a..b) else {
                return false;
            };
            let toks = tokenize_words(clause);
            let (Some(t0), Some(t1)) = (toks.first(), toks.get(1)) else {
                return false;
            };
            let w0 = t0.raw(clause).trim_end_matches('.');
            let w1 = t1.raw(clause).trim_end_matches('.');
            w0.chars().count() >= 2
                && w0.starts_with(char::is_uppercase)
                && !is_non_name_sentence_starter(w0)
                && !is_non_person_cap(w0)
                && !REPUBLIC_ABBREVS.contains(&w0)
                && is_singular_past_verb(w1)
        })
}

/// Verifies fail-closed that `text` is a standalone public hodonym/eponym/toponym or empty form
/// with zero natural persons outside the verified public span and zero confidential/identity cues.
#[must_use]
pub fn is_standalone_public_eponym_doc(text: &str, hits: &[Hit]) -> bool {
    if has_ru_identity_document(text)
        || super::super::defense::quasi(text)
        || has_high_entropy_ascii_token(text)
        || has_unmasked_digit_sequence(text)
        || text.contains("://")
        || !armored_ranges(text).is_empty()
        || has_concrete_house_or_postal(text)
    {
        return false;
    }
    if is_empty_form_or_null_header(text) {
        return hits.iter().all(|h| {
            !matches!(
                h.kind,
                Kind::Person | Kind::Employee | Kind::CommercialSecret | Kind::Patient
            )
        });
    }
    if has_private_residence_cue(text) || has_tabular_delimiters(text) {
        return false;
    }
    let places = find_public_place_spans(text);
    if !places.is_empty() {
        let rem = blank_public_place_spans(text, &places);
        if has_initials_pair(&rem) {
            return false;
        }
        let (rem_p, rem_m) = named(&rem, &[], false);
        if !rem_p
            && !rem_m
            && !has_adjacent_clause_person_subject(text, &places)
            && hits
                .iter()
                .all(|h| hit_covered_by_places(text, h, &places))
        {
            return true;
        }
    }
    !has_initials_pair(text) && is_standalone_macro_geo_doc(text, hits)
}
