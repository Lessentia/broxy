//! Fail-closed rural settlement toponym confirmation requiring concrete municipal/infrastructure
//! grammatical context (rejecting OVS person-subject traps and adverbial predicates).

use super::super::lexicon::{
    is_geo_non_person, is_init_surname_or_name, is_patronymic_word, is_short_asian_title,
};
use super::{REPUBLIC_ABBREVS, WordTok, fold_ru, gap_has_break, is_cap_name_word};

const MUNICIPAL_SVO_VERBS: &[&str] = &[
    "обновил",
    "получил",
    "провел",
    "завершил",
    "подготовил",
    "утвердил",
    "запустил",
    "расширил",
    "представил",
];

const INFRA_3PL_VERBS: &[&str] = &[
    "подключили",
    "газифицировали",
    "благоустроили",
    "электрифицировали",
    "асфальтировали",
    "обеспечили",
];

const CIVIC_INFRA_OBJECTS: &[&str] = &[
    "оборудование",
    "электростанцию",
    "подстанцию",
    "газификацию",
    "котельную",
    "площадку",
    "праздник",
    "фестиваль",
    "ярмарку",
    "инфраструктуру",
    "водоснабжение",
    "освещение",
    "дорогу",
    "мост",
    "школу",
    "клуб",
    "сеть",
    "маршрут",
    "программу",
    "бюджет",
    "план",
    "ремонт",
    "строительство",
    "переправу",
    "навигацию",
    "систему",
    "парк",
    "сквер",
];

const INFRA_3PL_STEMS: &[&str] = &[
    "оптоволокон",
    "лини",
    "связ",
    "электростанц",
    "газ",
    "водоснабж",
    "дорог",
    "интернет",
    "энерг",
    "тепло",
    "котельн",
    "сет",
    "освещен",
];

/// Returns `true` when `toks[idx..]` is a nominative republic rural settlement toponym
/// (`Станица Вешенская`, `Наслег Хатырык подключили к оптоволоконной линии...`,
/// `Сумон Баян-Кол обновил оборудование...`) with concrete municipal/infrastructure context,
/// failing closed on OVS person-subject traps (`Аул Иванова посетила`,
/// `Аул Дзуццати открыл случайно во время экспедиции`).
pub(super) fn is_safe_rural_settlement_toponym(text: &str, toks: &[WordTok], idx: usize) -> bool {
    let (Some(head), Some(next)) = (toks.get(idx), toks.get(idx + 1)) else {
        return false;
    };
    let (head_raw, next_raw) = (head.raw(text), next.raw(text));
    if head_raw.ends_with('.') || gap_has_break(text, head.end, next.start) {
        return false;
    }
    let head_low = fold_ru(head_raw);
    if head_low == "станица" && is_cap_name_word(next_raw) {
        let next_low = fold_ru(next_raw.trim_end_matches('.'));
        return (next_low.ends_with("ская") || next_low.ends_with("цкая"))
            && !["овская", "евская", "инская"]
                .iter()
                .any(|s| next_low.ends_with(s))
            && !is_init_surname_or_name(&next_low);
    }
    matches!(
        head_low.as_str(),
        "наслег" | "сумон" | "арбан" | "сомон" | "аул"
    ) && is_non_surname_settlement_name(next_raw)
        && has_svo_municipal_predicate(text, toks, idx + 2)
}

fn is_non_surname_settlement_name(raw: &str) -> bool {
    if !is_cap_name_word(raw) || raw.ends_with('.') {
        return false;
    }
    raw.split(['-', '‑', '–'])
        .filter(|seg| !seg.is_empty())
        .all(|seg| {
            let low = fold_ru(seg);
            !is_init_surname_or_name(&low)
                && !is_short_asian_title(seg)
                && !is_patronymic_word(&low)
                && ![
                    "ов", "ова", "ев", "ева", "ин", "ина", "енко", "ский", "ская", "цкий", "цкая",
                ]
                .iter()
                .any(|s| low.ends_with(s))
        })
}

fn is_direct_object_adj(low: &str) -> bool {
    low.chars().count() >= 5
        && ["ую", "юю", "ый", "ий", "ой", "ое", "ее", "ые", "ие"]
            .iter()
            .any(|s| low.ends_with(s))
}

fn has_civic_direct_object(text: &str, toks: &[WordTok], start_idx: usize) -> bool {
    for step in 0..=2 {
        let Some(tok) = toks.get(start_idx + step) else {
            return false;
        };
        if let Some(prev) = (start_idx + step).checked_sub(1).and_then(|k| toks.get(k))
            && (prev.raw(text).ends_with('.') || gap_has_break(text, prev.end, tok.start))
        {
            return false;
        }
        let core = tok.raw(text).trim_end_matches('.');
        if !core.chars().all(char::is_lowercase) {
            return false;
        }
        let low = fold_ru(core);
        if CIVIC_INFRA_OBJECTS.contains(&low.as_str()) {
            return true;
        }
        if !is_direct_object_adj(&low) {
            return false;
        }
    }
    false
}

fn has_infra_3pl_tail(text: &str, toks: &[WordTok], start_idx: usize) -> bool {
    for step in 0..=4 {
        let Some(tok) = toks.get(start_idx + step) else {
            return false;
        };
        if let Some(prev) = (start_idx + step).checked_sub(1).and_then(|k| toks.get(k))
            && (prev.raw(text).ends_with('.') || gap_has_break(text, prev.end, tok.start))
        {
            return false;
        }
        let low = fold_ru(tok.raw(text).trim_end_matches('.'));
        if INFRA_3PL_STEMS.iter().any(|stem| low.starts_with(stem)) {
            return true;
        }
    }
    false
}

fn has_svo_municipal_predicate(text: &str, toks: &[WordTok], after_name_idx: usize) -> bool {
    let mut pred_idx = after_name_idx;
    if let (Some(prep), Some(geo)) = (toks.get(pred_idx), toks.get(pred_idx + 1))
        && let Some(prev) = toks.get(pred_idx.saturating_sub(1))
        && !gap_has_break(text, prev.end, prep.start)
        && !gap_has_break(text, prep.end, geo.start)
        && matches!(fold_ru(prep.raw(text)).as_str(), "в" | "во")
    {
        let geo_core = geo.raw(text).trim_end_matches('.');
        if REPUBLIC_ABBREVS.contains(&geo_core) || is_geo_non_person(&fold_ru(geo_core)) {
            pred_idx += 2;
        }
    }
    let (Some(prev), Some(verb)) = (toks.get(pred_idx.saturating_sub(1)), toks.get(pred_idx))
    else {
        return false;
    };
    let v_raw = verb.raw(text);
    if gap_has_break(text, prev.end, verb.start)
        || v_raw.ends_with('.')
        || !v_raw.chars().all(char::is_lowercase)
    {
        return false;
    }
    let v_low = fold_ru(v_raw);
    if INFRA_3PL_VERBS.contains(&v_low.as_str()) {
        return has_infra_3pl_tail(text, toks, pred_idx + 1);
    }
    MUNICIPAL_SVO_VERBS.contains(&v_low.as_str())
        && has_civic_direct_object(text, toks, pred_idx + 1)
}
