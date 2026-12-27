//! Clinical, initials/name-fragment, and financial/commercial quasi-identifier extractors.

use std::ops::ControlFlow;

use super::super::{
    ExtractedSignal,
    QuasiCategory::{self, ClinicalHint, FinancialDealHint, InitialsOrNameFragment},
    lexicon::*,
    push_best,
};

const BIGRAM_SLOTS: usize = 32 * 33;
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

static CLINICAL_IDX: BigramIndex<{ CLIN_PUBLIC_END + RARE_CLINICAL_STEMS.len() }> =
    BigramIndex::build(&[
        PERSONAL_CLINICAL_PHRASES,
        PUBLIC_MEDICAL_NORM_PHRASES,
        RARE_CLINICAL_STEMS,
    ]);
static NAME_FRAG_IDX: BigramIndex<5> = BigramIndex::build(&[NAME_FRAG_PHRASES]);
static FINANCIAL_IDX: BigramIndex<{ FIN_PUBLIC_LEN + FINANCIAL_DEAL_PHRASES.len() }> =
    BigramIndex::build(&[PUBLIC_COMMERCIAL_PHRASES, FINANCIAL_DEAL_PHRASES]);

struct BigramIndex<const N: usize> {
    first_mask: u32,
    spans: [(u8, u8); BIGRAM_SLOTS],
    entries: [(&'static [u8], u8); N],
}

impl<const N: usize> BigramIndex<N> {
    const fn build(tables: &[&[&'static str]]) -> Self {
        assert!(N <= 255, "bigram index exceeds u8 capacity");
        let (mut keys, mut entries) = ([0usize; N], [(b"".as_slice(), 0u8); N]);
        let (mut first_mask, mut total, mut ti) = (0u32, 0usize, 0usize);
        while ti < tables.len() {
            let mut pi = 0usize;
            while pi < tables[ti].len() {
                let decoded = decode_pattern(tables[ti][pi]);
                assert!(decoded.is_some(), "pattern outside Cyrillic bigram set");
                if let Some((c0, slot, tail)) = decoded {
                    assert!(total < N, "bigram index entry count mismatch");
                    first_mask |= 1u32 << c0;
                    let mut j = total;
                    while j > 0 && keys[j - 1] > slot {
                        keys[j] = keys[j - 1];
                        entries[j] = entries[j - 1];
                        j -= 1;
                    }
                    keys[j] = slot;
                    entries[j] = (tail, const_u8(total));
                    total += 1;
                }
                pi += 1;
            }
            ti += 1;
        }
        assert!(total == N, "bigram index entry count mismatch");
        let (mut spans, mut i) = ([(0u8, 0u8); BIGRAM_SLOTS], 0usize);
        while i < N {
            let (slot, start) = (keys[i], i);
            while i < N && keys[i] == slot {
                i += 1;
            }
            spans[slot] = (const_u8(start), const_u8(i - start));
        }
        Self {
            first_mask,
            spans,
            entries,
        }
    }

    fn scan(
        &self,
        folded: &str,
        mut on_match: impl FnMut(u8, usize) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        let total_len = folded.len();
        let mut rest = folded.as_bytes();
        while let Some((&b0, after_b0)) = rest.split_first() {
            if b0 != 0xD0 && b0 != 0xD1 {
                rest = after_b0;
                continue;
            }
            let Some((&b1, after_c0)) = after_b0.split_first() else {
                break;
            };
            if let Some(c0) = cyr_idx(b0, b1)
                && (self.first_mask & (1u32 << c0)) != 0
                && let Some((c1, tail)) = split_second(after_c0)
                && let Some(&(s, c)) = self.spans.get(usize::from(c0) * 33 + usize::from(c1))
                && c > 0
                && let Some(bucket) = self
                    .entries
                    .get(usize::from(s)..usize::from(s) + usize::from(c))
            {
                let pos = total_len.saturating_sub(rest.len());
                for &(pat_tail, id) in bucket {
                    if tail.starts_with(pat_tail) {
                        on_match(id, pos)?;
                    }
                }
            }
            rest = after_c0;
        }
        ControlFlow::Continue(())
    }
}

const fn decode_pattern(pat: &'static str) -> Option<(u8, usize, &'static [u8])> {
    let [b0, b1, rest @ ..] = pat.as_bytes() else {
        return None;
    };
    let (Some(c0), Some((c1, tail))) = (cyr_idx(*b0, *b1), split_second(rest)) else {
        return None;
    };
    Some((c0, const_usize(c0) * 33 + const_usize(c1), tail))
}

#[inline]
const fn cyr_idx(b0: u8, b1: u8) -> Option<u8> {
    if b0 == 0xD0 && matches!(b1, 0xB0..=0xBF) {
        Some(b1 - 0xB0)
    } else if b0 == 0xD1 && matches!(b1, 0x80..=0x8F) {
        Some(b1 - 0x80 + 16)
    } else {
        None
    }
}

#[inline]
const fn split_second(rest: &[u8]) -> Option<(u8, &[u8])> {
    if let [b' ', tail @ ..] = rest {
        return Some((32, tail));
    }
    if let [b2, b3, tail @ ..] = rest
        && let Some(c1) = cyr_idx(*b2, *b3)
    {
        return Some((c1, tail));
    }
    None
}

const fn const_u8(mut rem: usize) -> u8 {
    assert!(rem <= 255, "value exceeds u8::MAX");
    let mut out = 0u8;
    while rem > 0 {
        out += 1;
        rem -= 1;
    }
    out
}

const fn const_usize(mut rem: u8) -> usize {
    let mut out = 0usize;
    while rem > 0 {
        out += 1;
        rem -= 1;
    }
    out
}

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
    let _ = CLINICAL_IDX.scan(folded, |raw_id, pos| {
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
    if let Some(init_key) = detect_initials(text) {
        emit(InitialsOrNameFragment, &init_key, 8, tag, slot);
    } else if NAME_FRAG_IDX
        .scan(folded, |_, _| ControlFlow::Break(()))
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
    let suppressed = FINANCIAL_IDX
        .scan(folded, |raw_id, _| {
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
