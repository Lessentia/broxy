//! Context and geometry for the optional R4 policy. No access to verification corpora.
use super::wire::Kind;
use daachorse::DoubleArrayAhoCorasick;
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Genre {
    Medical,
    Public,
    Code,
    Business,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    Individual,
    Confidential,
    Quasi,
    Absent,
}
#[derive(Clone, Copy)]
pub struct Context {
    pub genre: Genre,
    pub anchor: Anchor,
    pub evidence: usize,
    pub refs: usize,
    pub explicit_anchor: bool,
    pub has_person_name: bool,
    pub has_multi_word_name: bool,
}
pub struct Priors {
    lexicon: DoubleArrayAhoCorasick<usize>,
    labels: Vec<usize>,
}
mod assess;
mod code;
mod docs;
pub mod eponym;
mod lexicon;
mod residual;
mod terms;
use assess::{adjust_place_votes, classify_genre, resolve_anchor, scan_names};
pub(crate) use code::{has_bsl_code_syntax, is_clean_1c_query_snippet};
pub(crate) use docs::{has_ru_identity_document, ru_identity_document_hits};
pub use eponym::{
    PublicPlaceKind, PublicPlaceSpan, find_public_place_spans, is_empty_form_or_null_header,
    is_standalone_public_eponym_doc,
};
pub(crate) use eponym::{
    is_icd10_token, is_minzdrav_nomenclature_token, is_public_medical_catalog_line,
    leading_medical_catalog_code_end, minzdrav_drug_table_numeric_range,
};
pub(crate) use lexicon::{
    at_sentence_start, extend_trailing_name_suffix, is_init_surname_or_name, is_institutional_cap,
    is_non_name_sentence_starter, is_non_person_cap, is_patronymic_word, is_short_asian_caps,
};
pub use residual::harmless_residual;
pub(crate) use residual::has_code_text_person_hit;
pub(crate) use residual::named;
use terms::TERMS;

impl Priors {
    pub fn new() -> Result<Self, &'static str> {
        let labels = TERMS
            .iter()
            .enumerate()
            .flat_map(|(i, words)| std::iter::repeat_n(i, words.len()))
            .collect();
        let lexicon =
            DoubleArrayAhoCorasick::new(TERMS.iter().flat_map(|words| words.iter().copied()))
                .map_err(|_| "prior dictionary")?;
        Ok(Self { lexicon, labels })
    }
    pub fn assess(&self, text: &str) -> Context {
        let folded = text.to_lowercase().replace('ё', "е");
        let mut votes = self.count_votes(&folded);
        let place_spans = find_public_place_spans(text);
        let empty_form = place_spans.is_empty() && is_empty_form_or_null_header(text);
        adjust_place_votes(&folded, &place_spans, empty_form, &mut votes);
        let (genre, evidence) = classify_genre(text, votes[0], votes[1], votes[2]);
        let locked = if text.contains(['@', '{']) {
            broxy_proxy::domain::gate2_proto::armored_ranges(text)
        } else {
            Vec::new()
        };
        let (has_person_name, has_multi_word_name) =
            scan_names(text, &place_spans, &locked, genre == Genre::Code);
        let (anchor, explicit_anchor) = resolve_anchor(
            text,
            &folded,
            votes,
            genre,
            evidence,
            &locked,
            has_person_name,
        );
        Context {
            genre,
            anchor,
            evidence,
            refs: locked.len(),
            explicit_anchor,
            has_person_name,
            has_multi_word_name,
        }
    }

    fn count_votes(&self, folded: &str) -> [usize; 12] {
        let mut votes = [0usize; 12];
        for m in self.lexicon.find_overlapping_iter(folded.as_bytes()) {
            if let Some(&i) = self.labels.get(m.value())
                && let Some(n) = votes.get_mut(i)
            {
                let needs_left_boundary = i == 3
                    && folded.get(m.start()..m.end()).is_some_and(|s| {
                        matches!(
                            s,
                            "ул." | "кв." | "г.р." | "моб." | "тел.:" | "ф.и.о" | "фио"
                        )
                    });
                if needs_left_boundary
                    && folded
                        .get(..m.start())
                        .and_then(|p| p.chars().next_back())
                        .is_some_and(char::is_alphabetic)
                {
                    continue;
                }
                *n += 1;
            }
        }
        votes
    }
}
pub fn strictest(left: Kind, right: Kind) -> Kind {
    fn rank(k: Kind) -> u8 {
        match k {
            Kind::Person => 0,
            Kind::Address => 1,
            Kind::Employee => 2,
            Kind::CommercialSecret => 3,
            Kind::Patient => 4,
        }
    }
    if rank(left) >= rank(right) {
        left
    } else {
        right
    }
}
fn trailing_word(prefix: &str) -> Option<&str> {
    prefix.rsplit(|c: char| !c.is_alphabetic()).next()
}
fn is_sht(prefix: &str) -> bool {
    trailing_word(prefix).is_some_and(|word| word.to_lowercase() == "шт")
}
fn abbreviated(prefix: &str) -> bool {
    let Some(word) = trailing_word(prefix) else {
        return false;
    };
    (word.chars().count() == 1 && word.starts_with(char::is_uppercase))
        || matches!(
            word.to_lowercase().as_str(),
            "ул" | "пр"
                | "ст"
                | "д"
                | "г"
                | "с"
                | "им"
                | "кв"
                | "п"
                | "т"
                | "ч"
                | "пос"
                | "корп"
                | "стр"
                | "обл"
                | "р"
                | "пер"
                | "тел"
                | "см"
                | "руб"
        )
}
pub fn boundaries(text: &str) -> Vec<usize> {
    let mut points = vec![0];
    for (i, c) in text.char_indices() {
        if c == '.'
            && let Some(prefix) = text.get(..i)
            && is_sht(prefix)
            && let Some(rest) = text.get(i + 1..)
        {
            // Keep `'.'` inside `"шт."` before newline/EOF/lowercase continuations,
            // but split AFTER `'.'` when inline whitespace starts a capitalized sentence.
            let is_inline_ws = |ch: char| ch.is_whitespace() && !matches!(ch, '\n' | '\r');
            if rest.starts_with(is_inline_ws)
                && rest
                    .trim_start_matches(is_inline_ws)
                    .chars()
                    .next()
                    .is_some_and(char::is_uppercase)
            {
                let after = i + c.len_utf8();
                points.extend([after, after]);
            }
            continue;
        }
        let stop = c == '.'
            && text.get(i + 1..).is_some_and(|s| {
                s.is_empty()
                    || (s.starts_with(char::is_whitespace)
                        && !text.get(..i).is_some_and(abbreviated))
            });
        if stop || matches!(c, ';' | '\n' | '!' | '?') {
            points.extend([i, i + c.len_utf8()]);
        }
    }
    points.push(text.len());
    points
}
/// Count only intervals containing text, irrespective of trailing punctuation.
pub fn multiple_clauses(text: &str) -> bool {
    boundaries(text)
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|&[a, b]| text.get(a..b))
        .filter(|s| s.contains(char::is_alphanumeric))
        .nth(1)
        .is_some()
}
// Backtrack the best legal BIO path. A small opening cost suppresses isolated
// marginal positives. Non-content positions cannot emit spans.
pub fn viterbi(rows: &[f32], positions: &[(usize, usize)]) -> Result<Vec<f32>, &'static str> {
    if rows.len() != positions.len() * 11 || rows.iter().any(|x| !x.is_finite()) {
        return Err("bad emissions");
    }
    let mut back = Vec::with_capacity(positions.len());
    let mut best = [f32::NEG_INFINITY; 11];
    best[0] = 0.;
    for (row, (a, b)) in rows.as_chunks::<11>().0.iter().zip(positions) {
        let mut next = [f32::NEG_INFINITY; 11];
        let mut prev = [0usize; 11];
        for (j, ((&logit, best_next), predecessor)) in
            row.iter().zip(&mut next).zip(&mut prev).enumerate()
        {
            if j != 0 && a == b {
                continue;
            }
            for (k, &value) in best.iter().enumerate() {
                if j != 0 && j % 2 == 0 && k != j && k + 1 != j {
                    continue;
                }
                let cost = if j % 2 == 1 { 0.75 } else { 0. };
                let candidate = value + logit - cost;
                if candidate > *best_next {
                    *best_next = candidate;
                    *predecessor = k;
                }
            }
        }
        best = next;
        back.push(prev);
    }
    let (mut at, _) = best
        .iter()
        .enumerate()
        .filter(|(_, v)| v.is_finite())
        .max_by(|a, b| a.1.total_cmp(b.1))
        .ok_or("no legal path")?;
    let mut output = vec![0.; rows.len()];
    for (row, prev) in output.as_chunks_mut::<11>().0.iter_mut().zip(back).rev() {
        *row.get_mut(at).ok_or("tag")? = 1.;
        at = *prev.get(at).ok_or("invalid path")?;
    }
    Ok(output)
}
