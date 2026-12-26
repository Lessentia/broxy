//! Span scanners for standalone public hodonyms, eponyms, and republic administrative toponyms.

use super::super::docs::has_ru_identity_document;
use super::checks::{
    consume_cap_run, followed_by_bare_house_number, has_concrete_house_or_postal,
    has_private_residence_cue, hodonym_name_start, is_admin_toponym_modifier,
};
use super::rural::is_safe_rural_settlement_toponym;
use super::{
    PublicPlaceKind, PublicPlaceSpan, WordTok, fold_ru, gap_has_break, is_cap_name_word,
    is_initial_tok, tokenize_words,
};

const VENUE_NOUNS: &[&str] = &[
    "театр", "театра", "театру", "театром", "театре", "парк", "парка", "парку", "парком", "парке",
    "университет", "университета", "университету", "университетом", "университете", "библиотека",
    "библиотеки", "библиотеке", "библиотеку", "библиотекой", "аэропорт", "аэропорта", "аэропорту",
    "аэропортом", "аэропорте", "филармония", "филармонии", "филармонию", "филармонией", "музей",
    "музея", "музею", "музеем", "музее", "институт", "института", "институту", "институтом",
    "институте", "дворец", "дворца", "дворцу", "дворцом", "дворце", "ансамбль", "ансамбля",
    "ансамблю", "ансамблем", "ансамбле", "колледж", "колледжа", "колледжу", "колледжем",
    "колледже", "сад", "сада", "саду", "садом", "саде", "памятник", "памятника", "памятнику",
    "памятником", "памятнике", "набережная", "набережной", "набережную", "сквер", "сквера",
    "скверу", "сквером", "сквере",
];

/// Small closed table of fixed canonical 2-word scientific/medical eponym terms
/// (`(exact inflected head noun forms, exact eponym surname)`). NEVER matches arbitrary
/// adjacent capitalized surnames or given names (`Пробу Иванова сдала утром`).
const FIXED_SCIENTIFIC_EPONYMS: &[(&[&str], &str)] = &[
    (&["синдром", "синдрома", "синдрому", "синдромом", "синдроме"], "марфана"),
    (&["синдром", "синдрома", "синдрому", "синдромом", "синдроме"], "жильбера"),
    (&["болезнь", "болезни", "болезнью"], "паркинсона"),
    (&["болезнь", "болезни", "болезнью"], "альцгеймера"),
    (&["проба", "пробы", "пробе", "пробу", "пробой"], "манту"),
    (&["проба", "пробы", "пробе", "пробу", "пробой"], "вальсальвы"),
    (&["проба", "пробы", "пробе", "пробу", "пробой"], "кумбса"),
    (&["таблица", "таблицы", "таблице", "таблицу", "таблицей"], "менделеева"),
    (&["ряд", "ряда", "ряду", "ряде"], "фурье"),
    (&["закон", "закона", "закону", "законом", "законе"], "ома"),
    (&["закон", "закона", "закону", "законом", "законе"], "архимеда"),
    (&["закон", "закона", "закону", "законом", "законе"], "ньютона"),
    (&["теорема", "теоремы", "теореме", "теорему", "теоремой"], "пифагора"),
    (&["теорема", "теоремы", "теореме", "теорему", "теоремой"], "виета"),
    (&["шкала", "шкалы", "шкале", "шкалу", "шкалой"], "апгар"),
    (&["триада", "триады", "триаде", "триаду", "триадой"], "вирхова"),
    (&["неравенство", "неравенства", "неравенству", "неравенством", "неравенстве"], "коши"),
    (
        &["неравенство", "неравенства", "неравенству", "неравенством", "неравенстве"],
        "коши-буняковского",
    ),
    (
        &[
            "преобразование", "преобразования", "преобразованию", "преобразованием",
            "преобразовании",
        ],
        "лапласа",
    ),
];

fn matches_fixed_scientific_pair(head_low: &str, name_low: &str) -> bool {
    FIXED_SCIENTIFIC_EPONYMS
        .iter()
        .any(|&(heads, surname)| surname == name_low && heads.contains(&head_low))
}

pub(super) fn is_fixed_scientific_span(text: &str, span: &PublicPlaceSpan) -> bool {
    if span.kind != PublicPlaceKind::Eponym {
        return false;
    }
    let Some(slice) = text.get(span.range.clone()) else {
        return false;
    };
    let mut parts = slice.split_whitespace();
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    matches_fixed_scientific_pair(&fold_ru(a), &fold_ru(b.trim_end_matches('.')))
}

fn try_hodonym(text: &str, words: &[WordTok], idx: usize) -> Option<PublicPlaceSpan> {
    let head = words.get(idx)?;
    let name_start = hodonym_name_start(text, words, idx)?;
    let end = consume_cap_run(text, words, name_start, 2)?;
    if followed_by_bare_house_number(text, end) {
        return None;
    }
    Some(PublicPlaceSpan {
        kind: PublicPlaceKind::Hodonym,
        range: head.start..end,
    })
}

fn try_venue_eponym(text: &str, toks: &[WordTok], idx: usize) -> Option<PublicPlaceSpan> {
    let head = toks.get(idx)?;
    for skip in 0..=4 {
        let im_idx = idx + 1 + skip;
        let im_tok = toks.get(im_idx)?;
        if let Some(prev) = toks.get(im_idx - 1)
            && gap_has_break(text, prev.end, im_tok.start)
        {
            return None;
        }
        if matches!(fold_ru(im_tok.raw(text)).as_str(), "им." | "имени") {
            let mut cur = im_idx + 1;
            let mut initials = 0usize;
            while initials < 2
                && let Some(t) = toks.get(cur)
                && is_initial_tok(t.raw(text))
            {
                initials += 1;
                cur += 1;
            }
            let end = consume_cap_run(text, toks, cur, 2)?;
            return Some(PublicPlaceSpan {
                kind: PublicPlaceKind::Eponym,
                range: head.start..end,
            });
        }
        if !im_tok
            .raw(text)
            .chars()
            .all(|c| c.is_lowercase() || matches!(c, '-' | '‑' | '–'))
        {
            return None;
        }
    }
    None
}

const MONUMENT_STATE_PREDICATES: &[&str] = &[
    "включен", "установлен", "расположен", "находится", "посвящен", "возведен", "сооружен",
    "отреставрирован", "обновлен", "украшен", "подсвечен", "признан", "внесен", "является",
];

fn is_dative_surname(raw: &str) -> bool {
    let w = fold_ru(raw.trim_end_matches('.'));
    w.chars().count() >= 5
        && ["ову", "еву", "ину", "скому", "цкому"]
            .iter()
            .any(|s| w.ends_with(s))
}

const MONUMENT_LOCATIVE_PLACES: &[&str] = &[
    "сквере", "парке", "саду", "площади", "аллее", "набережной", "бульваре", "центре", "дворе",
    "музее", "университете", "кампусе", "входа", "вокзала", "театра", "здания", "города",
    "столицы", "улицы", "проспекта",
];

fn tok_end_no_dot(tok: WordTok, raw: &str) -> usize {
    if raw.ends_with('.') { tok.end.saturating_sub(1) } else { tok.end }
}

fn has_monument_locative_after_stoit(text: &str, toks: &[WordTok], stoit_idx: usize) -> bool {
    let (Some(stoit), Some(prep)) = (toks.get(stoit_idx), toks.get(stoit_idx + 1)) else {
        return false;
    };
    let (s_raw, p_raw) = (stoit.raw(text), prep.raw(text));
    if s_raw.ends_with('.')
        || p_raw.ends_with('.')
        || gap_has_break(text, stoit.end, prep.start)
        || !matches!(fold_ru(p_raw).as_str(), "в" | "во" | "на" | "у" | "возле" | "около" | "перед" | "среди")
    {
        return false;
    }
    for step in 0..=1 {
        let (Some(prev), Some(tok)) = (toks.get(stoit_idx + 1 + step), toks.get(stoit_idx + 2 + step)) else {
            return false;
        };
        if prev.raw(text).ends_with('.') || gap_has_break(text, prev.end, tok.start) {
            return false;
        }
        let core = tok.raw(text).trim_end_matches('.');
        if !core.chars().all(char::is_lowercase) {
            return false;
        }
        if MONUMENT_LOCATIVE_PLACES.contains(&fold_ru(core).as_str()) {
            let tail = text.get(tok.end..).unwrap_or("").trim_start_matches([' ', '\t', '\u{a0}']);
            return tok.raw(text).ends_with('.')
                || tail.is_empty()
                || tail.starts_with(['.', '!', '?', ';', '\n', '\r']);
        }
    }
    false
}

fn has_monument_state_predicate(text: &str, toks: &[WordTok], name_idx: usize) -> bool {
    let (Some(name_tok), Some(pred_tok)) = (toks.get(name_idx), toks.get(name_idx + 1)) else {
        return false;
    };
    if name_tok.raw(text).ends_with('.') || gap_has_break(text, name_tok.end, pred_tok.start) {
        return false;
    }
    let raw = pred_tok.raw(text).trim_end_matches('.');
    if !raw.chars().all(char::is_lowercase) {
        return false;
    }
    let low = fold_ru(raw);
    MONUMENT_STATE_PREDICATES.contains(&low.as_str())
        || (low == "стоит" && has_monument_locative_after_stoit(text, toks, name_idx + 1))
}

fn try_monument_eponym(text: &str, toks: &[WordTok], idx: usize) -> Option<PublicPlaceSpan> {
    let (head, t1) = (toks.get(idx)?, toks.get(idx + 1)?);
    let raw1 = t1.raw(text);
    if gap_has_break(text, head.end, t1.start) || !is_cap_name_word(raw1) {
        return None;
    }
    let (end_tok, end_idx) = if !raw1.ends_with('.')
        && let Some(t2) = toks.get(idx + 2)
        && !gap_has_break(text, t1.end, t2.start)
        && is_cap_name_word(t2.raw(text))
        && fold_ru(raw1).ends_with(['у', 'ю'])
        && is_dative_surname(t2.raw(text))
    {
        (t2, idx + 2)
    } else if is_dative_surname(raw1) {
        (t1, idx + 1)
    } else {
        return None;
    };
    if !has_monument_state_predicate(text, toks, end_idx) {
        return None;
    }
    let end = tok_end_no_dot(*end_tok, end_tok.raw(text));
    (!followed_by_bare_house_number(text, end)).then_some(PublicPlaceSpan {
        kind: PublicPlaceKind::Eponym,
        range: head.start..end,
    })
}

fn is_venue_head(low: &str) -> bool {
    VENUE_NOUNS.contains(&low)
        || low.split_once(['-', '‑', '–']).is_some_and(|(left, right)| {
            !right.is_empty()
                && right
                    .chars()
                    .all(|c| c.is_lowercase() || matches!(c, '-' | '‑' | '–'))
                && VENUE_NOUNS.contains(&left)
        })
}

fn try_eponym(text: &str, toks: &[WordTok], idx: usize) -> Option<PublicPlaceSpan> {
    let head = toks.get(idx)?;
    let head_raw = head.raw(text);
    if head_raw.ends_with('.') {
        return None;
    }
    let low = fold_ru(head_raw);
    if let Some(t1) = toks.get(idx + 1)
        && !gap_has_break(text, head.end, t1.start)
    {
        let next_raw = t1.raw(text);
        let next_core = next_raw.trim_end_matches('.');
        if is_cap_name_word(next_raw) && matches_fixed_scientific_pair(&low, &fold_ru(next_core)) {
            return Some(PublicPlaceSpan {
                kind: PublicPlaceKind::Eponym,
                range: head.start..tok_end_no_dot(*t1, next_raw),
            });
        }
    }
    if low == "памятник"
        && let Some(span) = try_monument_eponym(text, toks, idx)
    {
        return Some(span);
    }
    if is_venue_head(&low) {
        return try_venue_eponym(text, toks, idx)
            .filter(|sp| !followed_by_bare_house_number(text, sp.range.end));
    }
    None
}

fn try_admin_toponym(text: &str, toks: &[WordTok], idx: usize) -> Option<PublicPlaceSpan> {
    let head = toks.get(idx)?;
    let next = toks.get(idx + 1)?;
    if gap_has_break(text, head.end, next.start) {
        return None;
    }
    let next_raw = next.raw(text);
    let end = tok_end_no_dot(*next, next_raw);
    if followed_by_bare_house_number(text, end) {
        return None;
    }
    let ok = is_admin_toponym_modifier(head.raw(text), Some(next_raw))
        || is_safe_rural_settlement_toponym(text, toks, idx);
    ok.then_some(PublicPlaceSpan {
        kind: PublicPlaceKind::AdminToponym,
        range: head.start..end,
    })
}

/// Finds standalone public hodonym, explicit `им.`/`имени` venue eponym, and adjectival
/// administrative toponym spans (fail-closed on house/postal numbers, residence cues,
/// identity docs, armored refs, or arbitrary adjacent personal names).
#[must_use]
pub fn find_public_place_spans(text: &str) -> Vec<PublicPlaceSpan> {
    if text.contains("://")
        || has_private_residence_cue(text)
        || has_concrete_house_or_postal(text)
        || super::super::super::defense::quasi(text)
        || super::super::super::cascade::has_unmasked_digit_sequence(text)
        || (text.contains(['@', '{', '<'])
            && !broxy_proxy::domain::gate2_proto::armored_ranges(text).is_empty())
    {
        return Vec::new();
    }
    let toks = tokenize_words(text);
    let mut found: Vec<PublicPlaceSpan> = Vec::new();
    for idx in 0..toks.len() {
        let cand = try_hodonym(text, &toks, idx)
            .or_else(|| try_eponym(text, &toks, idx))
            .or_else(|| try_admin_toponym(text, &toks, idx));
        if let Some(span) = cand {
            if let Some(last) = found.last_mut()
                && span.range.start <= last.range.end
            {
                last.range.end = last.range.end.max(span.range.end);
            } else {
                found.push(span);
            }
        }
    }
    if !found.is_empty() && has_ru_identity_document(text) {
        return Vec::new();
    }
    found
}

/// Replaces verified public place spans with a lowercase placeholder so `named()` inspects
/// only the remainder while preserving mid-sentence position for trailing surnames.
#[must_use]
pub(crate) fn blank_public_place_spans(text: &str, spans: &[PublicPlaceSpan]) -> String {
    if spans.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for sp in spans {
        if let Some(head) = text.get(cursor..sp.range.start) {
            out.push_str(head);
        }
        out.push_str(" место ");
        cursor = sp.range.end;
    }
    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    out
}
