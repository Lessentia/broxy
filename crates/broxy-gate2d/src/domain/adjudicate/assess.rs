//! Helper stages for `Priors::assess`: place-vote adjustment, genre classification,
//! name scanning, and anchor resolution.

use super::code;
use super::docs::has_ru_identity_document;
use super::eponym::{
    PublicPlaceSpan, blank_public_place_spans, has_adjacent_clause_person_subject,
    is_minzdrav_drug_table_row, is_public_medical_catalog_line, leading_medical_catalog_code_end,
};
use super::lexicon::{ORDINARY_CONFIDENTIAL, is_statutory_public_law_conf};
use super::residual::named;
use super::terms::TERMS;
use super::{Anchor, Genre};
use std::ops::Range;

fn has_secret_word(folded: &str) -> bool {
    folded.split(|c: char| !c.is_alphabetic()).any(|word| {
        word.starts_with("секрет") && !word.starts_with("секретар") && !word.starts_with("секрец")
    })
}

fn contains_direct_term(folded: &str, term: &str) -> bool {
    if !matches!(
        term,
        "ул." | "кв." | "г.р." | "моб." | "тел.:" | "ф.и.о" | "фио"
    ) {
        return folded.contains(term);
    }
    folded.match_indices(term).any(|(pos, _)| {
        !folded
            .get(..pos)
            .and_then(|p| p.chars().next_back())
            .is_some_and(char::is_alphabetic)
    })
}

pub(super) fn adjust_place_votes(
    folded: &str,
    place_spans: &[PublicPlaceSpan],
    empty_form: bool,
    votes: &mut [usize; 12],
) {
    if !place_spans.is_empty() {
        votes[3] = TERMS.get(3).map_or(0, |w| {
            w.iter()
                .filter(|&&term| term != "ул." && contains_direct_term(folded, term))
                .count()
        });
    } else if empty_form {
        votes[3] = 0;
        votes[10] = 0;
    }
}

pub(super) fn classify_genre(text: &str, med: usize, law: usize, code_v: usize) -> (Genre, usize) {
    let numbered = text.split_whitespace().next().is_some_and(|s| {
        s.len() <= 15
            && s.ends_with(['.', ')'])
            && s.trim_end_matches(['.', ')'])
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    });
    let code_votes = code_v + usize::from(code::has_bsl_code_syntax(text));
    let med_votes = med
        + usize::from(
            leading_medical_catalog_code_end(text).is_some()
                || (is_minzdrav_drug_table_row(text) && is_public_medical_catalog_line(text)),
        );
    if code_votes > 0 {
        (Genre::Code, code_votes)
    } else if med_votes > 0 {
        (Genre::Medical, med_votes)
    } else if law > 0 || numbered {
        (Genre::Public, law + usize::from(numbered))
    } else {
        (Genre::Business, 0)
    }
}

pub(super) fn scan_names(
    text: &str,
    place_spans: &[PublicPlaceSpan],
    locked: &[Range<usize>],
    is_code: bool,
) -> (bool, bool) {
    if !place_spans.is_empty() {
        let rem = blank_public_place_spans(text, place_spans);
        let rem_locked = if rem.contains(['@', '{']) {
            broxy_proxy::domain::gate2_proto::armored_ranges(&rem)
        } else {
            Vec::new()
        };
        let (has_p, has_m) = named(&rem, &rem_locked, is_code);
        if !has_p && !has_m && !is_code && has_adjacent_clause_person_subject(text, place_spans) {
            return (true, false);
        }
        (has_p, has_m)
    } else {
        named(text, locked, is_code)
    }
}

pub(super) fn resolve_anchor(
    text: &str,
    folded: &str,
    votes: [usize; 12],
    genre: Genre,
    evidence: usize,
    locked: &[Range<usize>],
    has_person_name: bool,
) -> (Anchor, bool) {
    let [
        med,
        law,
        _,
        direct_strict,
        secret_strict,
        role,
        place,
        illness,
        village,
        short,
        direct_soft,
        secret_soft,
    ] = votes;
    let restriction = short > 0
        && folded
            .split(|c: char| !c.is_alphabetic())
            .any(|word| matches!(word, "нда" | "дсп" | "nda"));
    let ordinary_conf = ORDINARY_CONFIDENTIAL.iter().any(|k| folded.contains(k))
        || (genre == Genre::Public && law > 0 && is_statutory_public_law_conf(folded));
    let soft_conf = (secret_soft > 0 || has_secret_word(folded))
        && !ordinary_conf
        && !(genre == Genre::Code && super::super::surface::declaration(text));
    // A bare leading ATC/service code alone must never establish `public_norm`
    // or suppress `secret_soft` / `direct_soft` (e.g. `A10AE внутренний прайс 500 рублей`).
    let public_norm =
        (genre == Genre::Medical && med > 0) || (genre == Genre::Public && evidence > 0);
    let has_unlocked_at = text
        .match_indices('@')
        .any(|(pos, _)| !locked.iter().any(|r| r.start <= pos && pos < r.end));
    let has_identity_doc = has_ru_identity_document(text);
    if role + place + illness + village > 0 && super::super::defense::quasi(text) {
        (Anchor::Quasi, true)
    } else if restriction || secret_strict > 0 || (soft_conf && !public_norm) {
        (Anchor::Confidential, true)
    } else if direct_strict > 0 || !locked.is_empty() || has_unlocked_at || has_identity_doc {
        (Anchor::Individual, true)
    } else if soft_conf {
        (Anchor::Confidential, false)
    } else if direct_soft > 0 {
        (Anchor::Individual, !public_norm)
    } else if has_person_name {
        (Anchor::Individual, false)
    } else {
        (Anchor::Absent, false)
    }
}
