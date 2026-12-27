//! Clinical, initials/name-fragment, and financial/commercial quasi-identifier extractors.

use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, BuildError, FindOverlappingIter};

use super::super::{
    ExtractedSignal,
    QuasiCategory::{self, ClinicalHint, FinancialDealHint, InitialsOrNameFragment},
    lexicon::{
        EPONYM_EXACT, EPONYM_STEMS, FINANCIAL_DEAL_PHRASES, NON_INITIAL_ABBREVS,
        PERSON_REF_PRECEDERS, PERSONAL_CLINICAL_PHRASES, PUBLIC_COMMERCIAL_PHRASES,
        PUBLIC_MEDICAL_NORM_PHRASES, RARE_CLINICAL_STEMS,
    },
    push_best,
};

const NAME_FRAGMENT_PHRASES: &[&str] = &[
    "по фамилии на ",
    "фамилия начинается",
    "имя начинается",
    "инициалы ",
    "иниц. ",
];

static CLINICAL_CONTEXT_AC: LazyLock<Result<AhoCorasick, BuildError>> = LazyLock::new(|| {
    AhoCorasick::new(
        PERSONAL_CLINICAL_PHRASES
            .iter()
            .copied()
            .chain(PUBLIC_MEDICAL_NORM_PHRASES.iter().copied()),
    )
});

static RARE_CLINICAL_AC: LazyLock<Result<AhoCorasick, BuildError>> =
    LazyLock::new(|| AhoCorasick::new(RARE_CLINICAL_STEMS));

static NAME_FRAG_AC: LazyLock<Result<AhoCorasick, BuildError>> =
    LazyLock::new(|| AhoCorasick::new(NAME_FRAGMENT_PHRASES));

static FINANCIAL_AC: LazyLock<Result<AhoCorasick, BuildError>> = LazyLock::new(|| {
    AhoCorasick::new(
        PUBLIC_COMMERCIAL_PHRASES
            .iter()
            .copied()
            .chain(FINANCIAL_DEAL_PHRASES.iter().copied()),
    )
});

enum ClinicalContext {
    SuppressedByPublicNorm,
    Personal(&'static str),
    Neutral,
}

fn overlapping<'a, 'h>(
    ac: &'a Result<AhoCorasick, BuildError>,
    haystack: &'h str,
) -> Option<FindOverlappingIter<'a, 'h>> {
    ac.as_ref().ok()?.try_find_overlapping_iter(haystack).ok()
}

fn emit_signal<T, F>(
    category: QuasiCategory,
    key: &str,
    bits: u16,
    tag: &mut F,
    slot: &mut Option<ExtractedSignal<T>>,
) where
    F: FnMut(QuasiCategory, &str) -> T,
{
    push_best(
        slot,
        ExtractedSignal {
            category,
            bucket_tag: tag(category, key),
            bits,
        },
    );
}

pub(super) fn extract_clinical<T, F>(
    folded: &str,
    words: &[&str],
    tag: &mut F,
    slot: &mut Option<ExtractedSignal<T>>,
) where
    F: FnMut(QuasiCategory, &str) -> T,
{
    let personal = match scan_clinical_context(folded) {
        ClinicalContext::SuppressedByPublicNorm => return,
        ClinicalContext::Personal(phrase) => Some(phrase),
        ClinicalContext::Neutral => None,
    };
    if let Some(stem) = find_first_rare_clinical_stem(folded, words) {
        emit_signal(ClinicalHint, stem, 10, tag, slot);
        return;
    }
    if let Some(phrase) = personal {
        emit_signal(ClinicalHint, phrase, 8, tag, slot);
    }
}

fn scan_clinical_context(folded: &str) -> ClinicalContext {
    let Some(iter) = overlapping(&CLINICAL_CONTEXT_AC, folded) else {
        return match PERSONAL_CLINICAL_PHRASES
            .iter()
            .find(|&&p| folded.contains(p))
        {
            Some(&phrase) => ClinicalContext::Personal(phrase),
            None if PUBLIC_MEDICAL_NORM_PHRASES
                .iter()
                .any(|p| folded.contains(p)) =>
            {
                ClinicalContext::SuppressedByPublicNorm
            }
            None => ClinicalContext::Neutral,
        };
    };
    let personal_len = PERSONAL_CLINICAL_PHRASES.len();
    let mut best_personal: Option<usize> = None;
    let mut has_public_norm = false;
    for mat in iter {
        let pat = mat.pattern().as_usize();
        if pat < personal_len {
            best_personal = Some(best_personal.map_or(pat, |prev| prev.min(pat)));
            if best_personal == Some(0) {
                break;
            }
        } else {
            has_public_norm = true;
        }
    }
    match best_personal.and_then(|idx| PERSONAL_CLINICAL_PHRASES.get(idx).copied()) {
        Some(phrase) => ClinicalContext::Personal(phrase),
        None if has_public_norm => ClinicalContext::SuppressedByPublicNorm,
        None => ClinicalContext::Neutral,
    }
}

fn find_first_rare_clinical_stem(folded: &str, words: &[&str]) -> Option<&'static str> {
    let Some(iter) = overlapping(&RARE_CLINICAL_AC, folded) else {
        return RARE_CLINICAL_STEMS
            .iter()
            .find(|&&s| {
                if s.contains(' ') {
                    folded.contains(s)
                } else {
                    words.iter().any(|w| w.trim_matches('.').starts_with(s))
                }
            })
            .copied();
    };
    let mut best: Option<usize> = None;
    for mat in iter {
        let idx = mat.pattern().as_usize();
        if best.is_some_and(|prev| idx >= prev) {
            continue;
        }
        let Some(&stem) = RARE_CLINICAL_STEMS.get(idx) else {
            continue;
        };
        if stem.contains(' ') || is_word_stem_start(folded, mat.start()) {
            best = Some(idx);
            if idx == 0 {
                break;
            }
        }
    }
    best.and_then(|idx| RARE_CLINICAL_STEMS.get(idx).copied())
}

fn is_word_stem_start(folded: &str, start: usize) -> bool {
    let Some(prefix) = folded.get(..start) else {
        return false;
    };
    prefix
        .trim_end_matches('.')
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_alphanumeric() && !matches!(c, '-' | '.' | '/'))
}

pub(super) fn extract_initials_or_name<T, F>(
    text: &str,
    folded: &str,
    tag: &mut F,
    slot: &mut Option<ExtractedSignal<T>>,
) where
    F: FnMut(QuasiCategory, &str) -> T,
{
    if let Some(init_key) = detect_initials(text) {
        emit_signal(InitialsOrNameFragment, &init_key, 8, tag, slot);
    } else if has_name_fragment(folded) {
        emit_signal(InitialsOrNameFragment, "name_frag", 8, tag, slot);
    }
}

fn has_name_fragment(folded: &str) -> bool {
    if let Ok(ac) = &*NAME_FRAG_AC {
        ac.is_match(folded)
    } else {
        NAME_FRAGMENT_PHRASES.iter().any(|k| folded.contains(k))
    }
}

fn detect_initials(text: &str) -> Option<String> {
    if !text.as_bytes().contains(&b'.') {
        return None;
    }
    let mut recent: [Option<&str>; 4] = [None; 4];
    let tokens = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '«' | '»'))
        .filter(|t| !t.is_empty());
    for tok in tokens {
        let [p4, p3, p2, p1] = recent;
        let trimmed = tok.trim_matches(['"', '\'', '!', '?']);
        if trimmed.ends_with('.') {
            if is_pair_initials(trimmed) {
                if !any_eponym([p3, p2, p1]) {
                    return Some(format!("init_pair:{trimmed}"));
                }
            } else if is_single_initial(trimmed)
                && let Some(prev) = p1
            {
                if is_single_initial(prev) {
                    if !any_eponym([p4, p3, p2]) {
                        return Some(format!("init_seq:{prev}{trimmed}"));
                    }
                } else if is_person_ref_preceder(prev) {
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

fn any_eponym(window: [Option<&str>; 3]) -> bool {
    window.into_iter().flatten().any(is_eponym_word)
}

fn is_person_ref_preceder(word: &str) -> bool {
    with_folded::<64, _>(word.trim_matches('.'), |low| {
        PERSON_REF_PRECEDERS.contains(&low)
    })
}

fn is_single_initial(tok: &str) -> bool {
    tok.strip_suffix('.').is_some_and(single_cyr_upper)
}

fn is_pair_initials(tok: &str) -> bool {
    let Some(without_trailing_dot) = tok.strip_suffix('.') else {
        return false;
    };
    let Some((a, b)) = without_trailing_dot.split_once('.') else {
        return false;
    };
    let valid_shape = single_cyr_upper(a)
        && (single_cyr_upper(b) || b.strip_prefix('-').is_some_and(single_cyr_upper));
    if !valid_shape {
        return false;
    }
    with_folded::<16, _>(tok, |low| !NON_INITIAL_ABBREVS.contains(&low))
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
        let owned = input.to_lowercase().replace('ё', "е");
        f(&owned)
    }
}

fn fold_to_stack<'a, const N: usize>(input: &str, buf: &'a mut [u8; N]) -> Option<&'a str> {
    let mut len = 0usize;
    for ch in input.chars() {
        for lower in ch.to_lowercase() {
            let mapped = if lower == 'ё' { 'е' } else { lower };
            let next_len = len.checked_add(mapped.len_utf8())?;
            let dst = buf.get_mut(len..next_len)?;
            mapped.encode_utf8(dst);
            len = next_len;
        }
    }
    let written = buf.get(..len)?;
    std::str::from_utf8(written).ok()
}

pub(super) fn extract_financial<T, F>(
    folded: &str,
    tag: &mut F,
    slot: &mut Option<ExtractedSignal<T>>,
) where
    F: FnMut(QuasiCategory, &str) -> T,
{
    if let Some(phrase) = find_financial_deal(folded) {
        emit_signal(FinancialDealHint, phrase, 8, tag, slot);
    }
}

fn find_financial_deal(folded: &str) -> Option<&'static str> {
    let Some(iter) = overlapping(&FINANCIAL_AC, folded) else {
        if PUBLIC_COMMERCIAL_PHRASES.iter().any(|p| folded.contains(p)) {
            return None;
        }
        return FINANCIAL_DEAL_PHRASES
            .iter()
            .find(|&&p| folded.contains(p))
            .copied();
    };
    let public_len = PUBLIC_COMMERCIAL_PHRASES.len();
    let mut best_deal: Option<usize> = None;
    for mat in iter {
        let Some(deal_idx) = mat.pattern().as_usize().checked_sub(public_len) else {
            return None;
        };
        best_deal = Some(best_deal.map_or(deal_idx, |prev| prev.min(deal_idx)));
    }
    best_deal.and_then(|idx| FINANCIAL_DEAL_PHRASES.get(idx).copied())
}
