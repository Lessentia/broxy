//! Clinical, initials/name-fragment, and financial/commercial quasi-identifier extractors.

mod bigram;

use std::{convert::Infallible, ops::ControlFlow};

use bigram::BigramIndex;

use super::super::{
    ExtractedSignal,
    QuasiCategory::{self, ClinicalHint, FinancialDealHint, InitialsOrNameFragment},
    lexicon::*,
    push_best,
};

const NAME_FRAG_PHRASES: &[&str] = &[
    "по фамилии на ",
    "фамилия начинается",
    "имя начинается",
    "инициалы ",
    "иниц. ",
];
const CLIN_PERSONAL_LEN: usize = PERSONAL_CLINICAL_PHRASES.len();
const CLIN_PUBLIC_END: usize = CLIN_PERSONAL_LEN + PUBLIC_MEDICAL_NORM_PHRASES.len();
const FIN_PUBLIC_LEN: usize = PUBLIC_COMMERCIAL_PHRASES.len();

type IndexedPatterns<const N: usize> = (BigramIndex<N>, [&'static [u8]; N]);

static CLINICAL: IndexedPatterns<{ CLIN_PUBLIC_END + RARE_CLINICAL_STEMS.len() }> =
    BigramIndex::build(&[
        PERSONAL_CLINICAL_PHRASES,
        PUBLIC_MEDICAL_NORM_PHRASES,
        RARE_CLINICAL_STEMS,
    ]);
static NAME_FRAG: IndexedPatterns<{ NAME_FRAG_PHRASES.len() }> =
    BigramIndex::build(&[NAME_FRAG_PHRASES]);
static FINANCIAL: IndexedPatterns<{ FIN_PUBLIC_LEN + FINANCIAL_DEAL_PHRASES.len() }> =
    BigramIndex::build(&[PUBLIC_COMMERCIAL_PHRASES, FINANCIAL_DEAL_PHRASES]);

fn emit<T>(
    category: QuasiCategory,
    key: &str,
    bits: u16,
    tag: &mut impl FnMut(QuasiCategory, &str) -> T,
    slot: &mut Option<ExtractedSignal<T>>,
) {
    let bucket_tag = tag(category, key);
    push_best(
        slot,
        ExtractedSignal {
            category,
            bucket_tag,
            bits,
        },
    );
}

pub(super) fn extract_clinical<T>(
    folded: &str,
    _words: &[&str],
    tag: &mut impl FnMut(QuasiCategory, &str) -> T,
    slot: &mut Option<ExtractedSignal<T>>,
) {
    let (mut best_personal, mut has_public_norm, mut best_rare) = (None, false, None);
    let (index, tails) = &CLINICAL;
    // A later phrase can change priority or suppression, so this scan cannot stop early.
    let ControlFlow::Continue(()) = index.scan::<Infallible>(tails, folded, |raw_id, pos| {
        let pat = usize::from(raw_id);
        if pat < CLIN_PERSONAL_LEN {
            best_personal = Some(best_personal.map_or(pat, |prev: usize| prev.min(pat)));
        } else if pat < CLIN_PUBLIC_END {
            has_public_norm = true;
        } else if let Some(rare_idx) = pat.checked_sub(CLIN_PUBLIC_END)
            && best_rare.is_none_or(|prev| rare_idx < prev)
            && let Some(&stem) = RARE_CLINICAL_STEMS.get(rare_idx)
            && (stem.contains(' ')
                || folded.get(..pos).is_some_and(|p| {
                    p.trim_end_matches('.')
                        .chars()
                        .next_back()
                        .is_none_or(|c| !c.is_alphanumeric() && !matches!(c, '-' | '.' | '/'))
                }))
        {
            best_rare = Some(rare_idx);
        }
        ControlFlow::Continue(())
    });
    if !has_public_norm || best_personal.is_some() {
        if let Some(&s) = best_rare.and_then(|i| RARE_CLINICAL_STEMS.get(i)) {
            emit(ClinicalHint, s, 10, tag, slot);
        } else if let Some(&p) = best_personal.and_then(|i| PERSONAL_CLINICAL_PHRASES.get(i)) {
            emit(ClinicalHint, p, 8, tag, slot);
        }
    }
}

pub(super) fn extract_initials_or_name<T>(
    text: &str,
    folded: &str,
    tag: &mut impl FnMut(QuasiCategory, &str) -> T,
    slot: &mut Option<ExtractedSignal<T>>,
) {
    let (index, tails) = &NAME_FRAG;
    if let Some(init_key) = detect_initials(text) {
        emit(InitialsOrNameFragment, &init_key, 8, tag, slot);
    } else if index
        .scan(tails, folded, |_, _| ControlFlow::Break(()))
        .is_break()
    {
        emit(InitialsOrNameFragment, "name_frag", 8, tag, slot);
    }
}

fn detect_initials(text: &str) -> Option<String> {
    if !text.as_bytes().contains(&b'.') {
        return None;
    }
    let mut recent: [Option<&str>; 4] = [None; 4];
    for tok in text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '«' | '»'))
        .filter(|t| !t.is_empty())
    {
        let [p4, p3, p2, p1] = recent;
        let trimmed = tok.trim_matches(['"', '\'', '!', '?']);
        if trimmed.ends_with('.') {
            if is_pair_initials(trimmed) {
                if ![p3, p2, p1].into_iter().flatten().any(is_eponym_word) {
                    return Some(format!("init_pair:{trimmed}"));
                }
            } else if is_single_initial(trimmed)
                && let Some(prev) = p1
            {
                if is_single_initial(prev) {
                    if ![p4, p3, p2].into_iter().flatten().any(is_eponym_word) {
                        return Some(format!("init_seq:{prev}{trimmed}"));
                    }
                } else if with_folded::<64, _>(prev.trim_matches('.'), |low| {
                    PERSON_REF_PRECEDERS.contains(&low)
                }) {
                    return Some(format!("init_role:{trimmed}"));
                }
            }
        }
        recent = [p3, p2, p1, Some(tok)];
    }
    None
}

/// Returns `true` when `word` is an eponymous cultural/academic marker preceding historical figures.
#[must_use]
pub fn is_eponym_word(word: &str) -> bool {
    with_folded::<64, _>(word.trim_matches('.'), |low| {
        EPONYM_EXACT.contains(&low) || EPONYM_STEMS.iter().any(|stem| low.starts_with(stem))
    })
}

fn is_single_initial(tok: &str) -> bool {
    tok.strip_suffix('.').is_some_and(single_cyr_upper)
}

fn is_pair_initials(tok: &str) -> bool {
    let Some((a, b)) = tok.strip_suffix('.').and_then(|s| s.split_once('.')) else {
        return false;
    };
    let valid_shape = single_cyr_upper(a)
        && (single_cyr_upper(b) || b.strip_prefix('-').is_some_and(single_cyr_upper));
    valid_shape && with_folded::<16, _>(tok, |low| !NON_INITIAL_ABBREVS.contains(&low))
}

fn single_cyr_upper(seg: &str) -> bool {
    let mut chars = seg.chars();
    matches!((chars.next(), chars.next()), (Some(c), None) if !c.is_ascii() && c.is_uppercase())
}

fn with_folded<const N: usize, R>(input: &str, f: impl FnOnce(&str) -> R) -> R {
    let mut buf = [0u8; N];
    if let Some(folded) = fold_to_stack(input, &mut buf) {
        f(folded)
    } else {
        f(&input.to_lowercase().replace('ё', "е"))
    }
}

fn fold_to_stack<'a, const N: usize>(input: &str, buf: &'a mut [u8; N]) -> Option<&'a str> {
    let mut len = 0usize;
    for ch in input.chars() {
        for lower in ch.to_lowercase() {
            let mapped = if lower == 'ё' { 'е' } else { lower };
            let next_len = len.checked_add(mapped.len_utf8())?;
            mapped.encode_utf8(buf.get_mut(len..next_len)?);
            len = next_len;
        }
    }
    std::str::from_utf8(buf.get(..len)?).ok()
}

pub(super) fn extract_financial<T>(
    folded: &str,
    tag: &mut impl FnMut(QuasiCategory, &str) -> T,
    slot: &mut Option<ExtractedSignal<T>>,
) {
    let mut best_deal = None;
    let (index, tails) = &FINANCIAL;
    let suppressed = index
        .scan(tails, folded, |raw_id, _| {
            let Some(deal_idx) = usize::from(raw_id).checked_sub(FIN_PUBLIC_LEN) else {
                return ControlFlow::Break(());
            };
            best_deal = Some(best_deal.map_or(deal_idx, |prev: usize| prev.min(deal_idx)));
            ControlFlow::Continue(())
        })
        .is_break();
    if !suppressed && let Some(&phrase) = best_deal.and_then(|idx| FINANCIAL_DEAL_PHRASES.get(idx))
    {
        emit(FinancialDealHint, phrase, 8, tag, slot);
    }
}
