//! Fail-closed house/postal number, private residence cue, and admin-toponym modifier checks.

use super::super::lexicon::{
    is_geo_non_person, is_init_surname_or_name, is_patronymic_word, is_short_asian_title,
};
use super::{REPUBLIC_ABBREVS, WordTok, fold_ru, gap_has_break, is_cap_name_word, tokenize_words};

const MUNICIPAL_SVO_VERBS: &[&str] = &[
    "обновил", "получил", "провел", "завершил", "подготовил", "утвердил", "открыл", "запустил",
    "ввел", "приступил", "расширил", "представил",
];

const PREPOSITIONS: &[&str] = &[
    "в", "во", "на", "за", "до", "от", "по", "при", "под", "без", "для", "про", "над", "через",
    "после", "перед", "около", "вместе", "рядом", "возле", "среди",
];

const HOUSE_NUM_MARKERS: &[&str] = &[
    "д.", "дом", "кв.", "корп.", "стр.", "оф.", "каб.", "подъезд",
];

const PRIVATE_RESIDENCE_STEMS: &[&str] = &[
    "прожива",
    "прописан",
    "живет",
    "живу",
    "жила",
    "жил ",
    "зарегистрирован по",
    "адрес регистрац",
    "адрес доставк",
    "адрес проживан",
    "домашний адрес",
    "получатель",
    "клиент",
    "пациент",
    "заказчик",
    "сотрудник",
    "досье",
    "доставит заказ по адресу",
];

const HODONYM_PREFIXES: &[&str] = &[
    "ул.",
    "улица",
    "пр.",
    "пр-т",
    "проспект",
    "бульвар",
    "бульваре",
    "б-р",
    "пер.",
    "переулок",
    "пл.",
    "площадь",
    "наб.",
    "набережная",
    "набережной",
    "шоссе",
    "проезд",
];

const ADMIN_UNIT_NOUNS: &[&str] = &[
    "край", "края", "крае", "краю", "краем", "улус", "улуса", "улусу", "улусом", "улусе",
    "кожуун", "кожууна", "кожууну", "кожууном", "кожууне", "аймак", "аймака", "аймаку",
    "аймаком", "аймаке", "наслег", "наслега", "наслегу", "наслегом", "наслеге", "сумон",
    "сумона", "сумону", "сумоном", "сумоне", "арбан", "арбана", "арбану", "арбаном", "арбане",
    "сомон", "сомона", "сомону", "сомоном", "сомоне", "район", "района", "району", "районом",
    "районе", "округ", "округа", "округу", "округом", "округе", "область", "области", "областью",
    "республика", "республики", "республике", "республику", "республикой", "аул", "аула", "аулу",
    "аулом", "ауле", "станица", "станицы", "станице", "станицу", "станицей",
];

const ADJ_TOPONYM_ENDINGS: &[&str] = &[
    "ский", "ская", "ское", "ские", "ского", "ской", "скому", "ским", "ском", "ских", "скую",
    "цкий", "цкая", "цкое", "цкие", "цкого", "цкой", "цкому", "цким", "цком", "цких", "цкую",
];

/// Returns `true` when `low` is an exact inflected Russian or republic administrative unit noun.
pub(crate) fn is_admin_unit_noun(low: &str) -> bool {
    ADMIN_UNIT_NOUNS.contains(&low)
}

/// Returns `true` for a capitalized adjectival toponym (`Намский`, `Дзун-Хемчикского`) modifying
/// an immediately following administrative unit noun (`улус`, `кожуун`, `аймак`, `район`, etc.).
pub(crate) fn is_admin_toponym_modifier(word: &str, next_word: Option<&str>) -> bool {
    let Some(next) = next_word else {
        return false;
    };
    if !word.starts_with(char::is_uppercase) {
        return false;
    }
    let next_low = fold_ru(next.trim_end_matches('.'));
    if !is_admin_unit_noun(&next_low) {
        return false;
    }
    let low = fold_ru(word);
    let last_part = low.rsplit(['-', '‑', '–']).next().unwrap_or(&low);
    ADJ_TOPONYM_ENDINGS.iter().any(|e| last_part.ends_with(e))
}

pub(super) fn consume_cap_run(
    text: &str,
    toks: &[WordTok],
    start_idx: usize,
    max_words: usize,
) -> Option<usize> {
    let mut cur = start_idx;
    let mut count = 0usize;
    let mut end_byte = None;
    while count < max_words
        && let Some(tok) = toks.get(cur)
    {
        if count > 0
            && let Some(prev) = toks.get(cur - 1)
            && (prev.raw(text).ends_with('.') || gap_has_break(text, prev.end, tok.start))
        {
            break;
        }
        let raw = tok.raw(text);
        if !is_cap_name_word(raw) {
            break;
        }
        let ends_sentence = raw.ends_with('.');
        end_byte = Some(if ends_sentence {
            tok.end.saturating_sub(1)
        } else {
            tok.end
        });
        count += 1;
        cur += 1;
        if ends_sentence {
            break;
        }
    }
    end_byte
}

pub(super) fn followed_by_bare_house_number(text: &str, end: usize) -> bool {
    let rest = text.get(end..).unwrap_or("");
    let trimmed = rest.trim_start_matches([' ', '\t', '\u{a0}']);
    let after_comma = trimmed
        .strip_prefix(',')
        .map_or(trimmed, |s| s.trim_start_matches([' ', '\t', '\u{a0}']));
    after_comma
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
}

fn has_house_marker_number(low: &str) -> bool {
    for marker in HOUSE_NUM_MARKERS {
        let mut cursor = 0usize;
        while let Some(rel) = low.get(cursor..).and_then(|s| s.find(marker)) {
            let pos = cursor + rel;
            let left_ok = pos == 0
                || low
                    .get(..pos)
                    .and_then(|s| s.chars().next_back())
                    .is_some_and(|c| c.is_whitespace() || matches!(c, ',' | ';' | '('));
            let after = low.get(pos + marker.len()..).unwrap_or("");
            let right_ws_or_dot = marker.ends_with('.') || after.starts_with(char::is_whitespace);
            if left_ok
                && right_ws_or_dot
                && after
                    .trim_start()
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit())
            {
                return true;
            }
            cursor = low.ceil_char_boundary(pos + 1);
        }
    }
    false
}

fn has_six_digit_postal(text: &str) -> bool {
    let mut digits = 0usize;
    let mut first_digit = b'0';
    for &b in text.as_bytes().iter().chain(std::iter::once(&b' ')) {
        if b.is_ascii_digit() {
            if digits == 0 {
                first_digit = b;
            }
            digits += 1;
        } else {
            if digits == 6 && (b'1'..=b'6').contains(&first_digit) {
                return true;
            }
            digits = 0;
        }
    }
    false
}

/// If `words[idx]` is a hodonym prefix (`ул.`, `пр.`, ...) optionally followed by `"им."`/`"имени"`,
/// returns the index of the first street-name token after verifying no gap break.
pub(super) fn hodonym_name_start(text: &str, words: &[WordTok], idx: usize) -> Option<usize> {
    let head = words.get(idx)?;
    if !HODONYM_PREFIXES.contains(&fold_ru(head.raw(text)).as_str()) {
        return None;
    }
    let mut name_start = idx + 1;
    if let Some(after_head) = words.get(name_start)
        && !gap_has_break(text, head.end, after_head.start)
        && matches!(fold_ru(after_head.raw(text)).as_str(), "им." | "имени")
    {
        name_start += 1;
    }
    let first_name = words.get(name_start)?;
    let prev_end = words.get(name_start - 1)?.end;
    (!gap_has_break(text, prev_end, first_name.start)).then_some(name_start)
}

fn has_hodonym_bare_house_number(text: &str) -> bool {
    let words = tokenize_words(text);
    (0..words.len()).any(|idx| {
        hodonym_name_start(text, &words, idx)
            .and_then(|name_start| consume_cap_run(text, &words, name_start, 3))
            .is_some_and(|end| followed_by_bare_house_number(text, end))
    })
}

/// Returns `true` when `text` contains a concrete house/apartment/office number or 6-digit RF postal index.
#[must_use]
pub(crate) fn has_concrete_house_or_postal(text: &str) -> bool {
    has_house_marker_number(&fold_ru(text))
        || has_six_digit_postal(text)
        || has_hodonym_bare_house_number(text)
}

/// Returns `true` when `words[idx..]` is a nominative republic rural settlement toponym
/// (`Станица Вешенская`, `Наслег Хатырык подключили...`, `Сумон Баян-Кол обновил оборудование...`)
/// whose grammatical frame rejects OVS person-subject traps (`Аул Иванова посетила`,
/// `Наслег Дзуццати осмотрел`).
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
    let (Some(prev), Some(verb), Some(next_tok)) = (
        toks.get(pred_idx.saturating_sub(1)),
        toks.get(pred_idx),
        toks.get(pred_idx + 1),
    ) else {
        return false;
    };
    if gap_has_break(text, prev.end, verb.start) || gap_has_break(text, verb.end, next_tok.start) {
        return false;
    }
    let v_raw = verb.raw(text);
    if v_raw.ends_with('.') || !v_raw.chars().all(char::is_lowercase) {
        return false;
    }
    let v_low = fold_ru(v_raw);
    let n_raw = next_tok.raw(text);
    if !n_raw.trim_end_matches('.').chars().all(char::is_lowercase) {
        return false;
    }
    if v_low.chars().count() >= 6 && v_low.ends_with("ли") {
        return true;
    }
    let n_low = fold_ru(n_raw.trim_end_matches('.'));
    MUNICIPAL_SVO_VERBS.contains(&v_low.as_str())
        && n_low.chars().count() >= 4
        && !PREPOSITIONS.contains(&n_low.as_str())
}

/// Returns `true` when `text` carries private residence, patient, client, or employee attribution cues.
#[must_use]
pub(crate) fn has_private_residence_cue(text: &str) -> bool {
    let low = fold_ru(text);
    if let Some(pos) = low.find("адрес")
        && low
            .get(pos + "адрес".len()..)
            .is_some_and(|s| s.trim_start().starts_with(':'))
    {
        return true;
    }
    PRIVATE_RESIDENCE_STEMS.iter().any(|stem| low.contains(stem))
}
