//! Span scanners for standalone public hodonyms, eponyms, and republic administrative toponyms.

use super::super::docs::has_ru_identity_document;
use super::checks::{
    HODONYM_PREFIXES, consume_cap_run, followed_by_bare_house_number,
    has_concrete_house_or_postal, has_private_residence_cue, is_admin_toponym_modifier,
};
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

/// Exact Russian inflected noun forms of scientific/medical eponym heads (NEVER prefix matching:
/// explicitly excludes `проблема`/`проблему`, `рядом`, `закончил`, `болезненный`, etc.).
const SCIENTIFIC_EPONYM_NOUNS: &[&str] = &[
    "синдром", "синдрома", "синдрому", "синдромом", "синдроме", "болезнь", "болезни", "болезнью",
    "теорема", "теоремы", "теореме", "теорему", "теоремой", "закон", "закона", "закону", "законом",
    "законе", "шкала", "шкалы", "шкале", "шкалу", "шкалой", "таблица", "таблицы", "таблице",
    "таблицу", "таблицей", "ряд", "ряда", "ряду", "ряде", "проба", "пробы", "пробе", "пробу",
    "пробой", "триада", "триады", "триаде", "триаду", "триадой", "преобразование",
    "преобразования", "преобразованию", "преобразованием", "преобразовании", "неравенство",
    "неравенства", "неравенству", "неравенством", "неравенстве",
];

const ADMIN_HEAD_NOUNS: &[&str] = &[
    "наслег", "наслега", "наслегу", "наслегом", "наслеге", "сумон", "сумона", "сумону", "сумоном",
    "сумоне", "арбан", "арбана", "арбану", "арбаном", "арбане", "сомон", "сомона", "сомону",
    "сомоном", "сомоне", "улус", "улуса", "улусу", "улусом", "улусе", "кожуун", "кожууна",
    "кожууну", "кожууном", "кожууне", "аймак", "аймака", "аймаку", "аймаком", "аймаке", "аул",
    "аула", "аулу", "аулом", "ауле", "станица", "станицы", "станице", "станицу", "станицей",
];

/// Rejects nominative masculine Russian surnames (`Иванов`, `Петров`, `Хайруллин`, `Смирнов`)
/// that cannot serve as a Russian genitive scientific eponym (`Марфана`, `Менделеева`, `Ома`).
fn is_nominative_ru_masculine_surname(word: &str) -> bool {
    let low = fold_ru(word.trim_end_matches('.'));
    ["ов", "ев", "ин", "ский", "цкий"]
        .iter()
        .any(|suf| low.ends_with(suf))
}

fn try_hodonym(text: &str, toks: &[WordTok], idx: usize) -> Option<PublicPlaceSpan> {
    let head = toks.get(idx)?;
    if !HODONYM_PREFIXES.contains(&fold_ru(head.raw(text)).as_str()) {
        return None;
    }
    let mut next_idx = idx + 1;
    if let Some(t1) = toks.get(next_idx)
        && !gap_has_break(text, head.end, t1.start)
        && matches!(fold_ru(t1.raw(text)).as_str(), "им." | "имени")
    {
        next_idx += 1;
    }
    let first_name = toks.get(next_idx)?;
    let prev_end = toks.get(next_idx - 1)?.end;
    if gap_has_break(text, prev_end, first_name.start) {
        return None;
    }
    let end = consume_cap_run(text, toks, next_idx, 3)?;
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
            let end = consume_cap_run(text, toks, cur, 3)?;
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

fn try_eponym(text: &str, toks: &[WordTok], idx: usize) -> Option<PublicPlaceSpan> {
    let head = toks.get(idx)?;
    let low = fold_ru(head.raw(text).trim_end_matches('.'));
    if low == "памятник"
        && let Some(t1) = toks.get(idx + 1)
        && !gap_has_break(text, head.end, t1.start)
        && let Some(end) = consume_cap_run(text, toks, idx + 1, 2)
    {
        return Some(PublicPlaceSpan {
            kind: PublicPlaceKind::Eponym,
            range: head.start..end,
        });
    }
    if SCIENTIFIC_EPONYM_NOUNS.contains(&low.as_str())
        && let Some(t1) = toks.get(idx + 1)
        && !gap_has_break(text, head.end, t1.start)
        && is_cap_name_word(t1.raw(text))
        && !is_nominative_ru_masculine_surname(t1.raw(text))
    {
        return Some(PublicPlaceSpan {
            kind: PublicPlaceKind::Eponym,
            range: head.start..t1.end,
        });
    }
    if VENUE_NOUNS.contains(&low.as_str()) {
        return try_venue_eponym(text, toks, idx);
    }
    None
}

fn try_admin_toponym(text: &str, toks: &[WordTok], idx: usize) -> Option<PublicPlaceSpan> {
    let head = toks.get(idx)?;
    let next = toks.get(idx + 1)?;
    if gap_has_break(text, head.end, next.start) {
        return None;
    }
    if is_admin_toponym_modifier(head.raw(text), Some(next.raw(text))) {
        return Some(PublicPlaceSpan {
            kind: PublicPlaceKind::AdminToponym,
            range: head.start..next.end,
        });
    }
    let head_low = fold_ru(head.raw(text).trim_end_matches('.'));
    if ADMIN_HEAD_NOUNS.contains(&head_low.as_str()) && is_cap_name_word(next.raw(text)) {
        return Some(PublicPlaceSpan {
            kind: PublicPlaceKind::AdminToponym,
            range: head.start..next.end,
        });
    }
    None
}

/// Finds standalone public hodonym, eponym, and administrative toponym spans (fail-closed:
/// returns empty on any concrete house/postal number, private residence cue, or identity doc).
#[must_use]
pub fn find_public_place_spans(text: &str) -> Vec<PublicPlaceSpan> {
    if has_concrete_house_or_postal(text)
        || has_private_residence_cue(text)
        || has_ru_identity_document(text)
        || super::super::super::defense::quasi(text)
        || super::super::super::cascade::has_unmasked_digit_sequence(text)
        || text.contains("://")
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
    found
}

/// Replaces verified public place spans with single ASCII spaces so `named()` inspects only remainder.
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
        out.push(' ');
        cursor = sp.range.end;
    }
    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    out
}
