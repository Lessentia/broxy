//! Independent reference derived from the details extractor at 40d33fcb1d21.

pub(super) use super::lexicon::*;
use super::{DetailsTriple, ExtractedSignal, QuasiCategory, TagTrace, push_best};

pub(super) fn extract_details(text: &str) -> (DetailsTriple, TagTrace) {
    let folded = text.to_lowercase().replace('ё', "е");
    let words: Vec<&str> = folded
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '.' | '/'))
        .filter(|w| !w.is_empty())
        .collect();
    let mut tags = Vec::new();
    let mut tag = |cat: QuasiCategory, key: &str| {
        tags.push((cat, key.to_owned()));
        key.to_owned()
    };
    let mut out: DetailsTriple = [None, None, None];
    let [clinical, initials, financial] = &mut out;
    extract_clinical(&folded, &words, &mut tag, clinical);
    extract_initials_or_name(text, &folded, &mut tag, initials);
    extract_financial(&folded, &mut tag, financial);
    (out, tags)
}

fn extract_clinical<T, F>(
    folded: &str,
    words: &[&str],
    tag: &mut F,
    slot: &mut Option<ExtractedSignal<T>>,
) where
    F: FnMut(QuasiCategory, &str) -> T,
{
    let personal = PERSONAL_CLINICAL_PHRASES
        .iter()
        .find(|&&p| folded.contains(p))
        .copied();
    let public_norm = PUBLIC_MEDICAL_NORM_PHRASES
        .iter()
        .any(|p| folded.contains(p));
    if public_norm && personal.is_none() {
        return;
    }
    for &stem in RARE_CLINICAL_STEMS {
        let matched = if stem.contains(' ') {
            folded.contains(stem)
        } else {
            words.iter().any(|w| w.trim_matches('.').starts_with(stem))
        };
        if matched {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::ClinicalHint,
                    bucket_tag: tag(QuasiCategory::ClinicalHint, stem),
                    bits: 10,
                },
            );
            return;
        }
    }
    if let Some(phrase) = personal {
        push_best(
            slot,
            ExtractedSignal {
                category: QuasiCategory::ClinicalHint,
                bucket_tag: tag(QuasiCategory::ClinicalHint, phrase),
                bits: 8,
            },
        );
    }
}

fn extract_initials_or_name<T, F>(
    text: &str,
    folded: &str,
    tag: &mut F,
    slot: &mut Option<ExtractedSignal<T>>,
) where
    F: FnMut(QuasiCategory, &str) -> T,
{
    if let Some(init_key) = detect_initials(text) {
        push_best(
            slot,
            ExtractedSignal {
                category: QuasiCategory::InitialsOrNameFragment,
                bucket_tag: tag(QuasiCategory::InitialsOrNameFragment, &init_key),
                bits: 8,
            },
        );
    } else if [
        "по фамилии на ",
        "фамилия начинается",
        "имя начинается",
        "инициалы ",
        "иниц. ",
    ]
    .iter()
    .any(|k| folded.contains(k))
    {
        push_best(
            slot,
            ExtractedSignal {
                category: QuasiCategory::InitialsOrNameFragment,
                bucket_tag: tag(QuasiCategory::InitialsOrNameFragment, "name_frag"),
                bits: 8,
            },
        );
    }
}

fn detect_initials(text: &str) -> Option<String> {
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '«' | '»'))
        .filter(|t| !t.is_empty())
        .collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        let trimmed = tok.trim_matches(['"', '\'', '!', '?']);
        if is_pair_initials(trimmed) {
            if !preceded_by_eponym(&tokens, idx) {
                return Some(format!("init_pair:{trimmed}"));
            }
            continue;
        }
        if is_single_initial(trimmed)
            && let Some(prev_idx) = idx.checked_sub(1)
            && let Some(&prev) = tokens.get(prev_idx)
        {
            if is_single_initial(prev) {
                if !preceded_by_eponym(&tokens, prev_idx) {
                    return Some(format!("init_seq:{prev}{trimmed}"));
                }
                continue;
            }
            let prev_low = prev.trim_matches('.').to_lowercase().replace('ё', "е");
            if PERSON_REF_PRECEDERS.contains(&prev_low.as_str()) {
                return Some(format!("init_role:{trimmed}"));
            }
        }
    }
    None
}

pub(super) fn is_eponym_word(word: &str) -> bool {
    let low = word.trim_matches('.').to_lowercase().replace('ё', "е");
    EPONYM_EXACT.contains(&low.as_str()) || EPONYM_STEMS.iter().any(|stem| low.starts_with(stem))
}

fn preceded_by_eponym(tokens: &[&str], idx: usize) -> bool {
    let start = idx.saturating_sub(3);
    tokens
        .get(start..idx)
        .is_some_and(|window| window.iter().any(|tok| is_eponym_word(tok)))
}

fn is_single_initial(tok: &str) -> bool {
    let Some(stem) = tok.strip_suffix('.') else {
        return false;
    };
    let mut chars = stem.chars();
    matches!((chars.next(), chars.next()), (Some(c), None) if !c.is_ascii() && c.is_uppercase())
}

fn is_pair_initials(tok: &str) -> bool {
    let low = tok.to_lowercase().replace('ё', "е");
    if NON_INITIAL_ABBREVS.contains(&low.as_str()) {
        return false;
    }
    let parts: Vec<&str> = tok.split('.').collect();
    matches!(parts.as_slice(), [a, b, ""] if single_cyr_upper(a) && single_cyr_upper(b))
        || matches!(
            parts.as_slice(),
            [a, b, ""] if single_cyr_upper(a) && b.strip_prefix('-').is_some_and(single_cyr_upper)
        )
}

fn single_cyr_upper(seg: &str) -> bool {
    let mut chars = seg.chars();
    matches!((chars.next(), chars.next()), (Some(c), None) if !c.is_ascii() && c.is_uppercase())
}

fn extract_financial<T, F>(folded: &str, tag: &mut F, slot: &mut Option<ExtractedSignal<T>>)
where
    F: FnMut(QuasiCategory, &str) -> T,
{
    if PUBLIC_COMMERCIAL_PHRASES.iter().any(|p| folded.contains(p)) {
        return;
    }
    for &phrase in FINANCIAL_DEAL_PHRASES {
        if folded.contains(phrase) {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::FinancialDealHint,
                    bucket_tag: tag(QuasiCategory::FinancialDealHint, phrase),
                    bits: 8,
                },
            );
            return;
        }
    }
}
