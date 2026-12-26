//! Fail-closed house/postal number, private residence cue, and admin-toponym modifier checks.

use super::{WordTok, fold_ru, gap_has_break, is_cap_name_word, tokenize_words};

const HOUSE_NUM_MARKERS: &[&str] = &[
    "д.", "д", "дом", "кв.", "кв", "корп.", "корп", "стр.", "стр", "оф.", "оф", "каб.", "каб",
    "подъезд",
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
            let attached_short = matches!(*marker, "д" | "кв")
                && after.chars().next().is_some_and(|c| c.is_ascii_digit());
            let right_ws_or_dot =
                marker.ends_with('.') || after.starts_with(char::is_whitespace) || attached_short;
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

fn has_place_bare_house_number(text: &str) -> bool {
    let words = tokenize_words(text);
    (0..words.len()).any(|idx| {
        let hodonym_hit = hodonym_name_start(text, &words, idx)
            .and_then(|name_start| consume_cap_run(text, &words, name_start, 3))
            .is_some_and(|end| followed_by_bare_house_number(text, end));
        if hodonym_hit {
            return true;
        }
        let (Some(head), Some(next)) = (words.get(idx), words.get(idx + 1)) else {
            return false;
        };
        if gap_has_break(text, head.end, next.start) {
            return false;
        }
        let next_end = if next.raw(text).ends_with('.') {
            next.end.saturating_sub(1)
        } else {
            next.end
        };
        let adj_toponym = is_admin_toponym_modifier(head.raw(text), Some(next.raw(text)))
            && followed_by_bare_house_number(text, next_end);
        let head_low = fold_ru(head.raw(text).trim_end_matches('.'));
        let settlement_hit = is_admin_unit_noun(&head_low)
            && consume_cap_run(text, &words, idx + 1, 2)
                .is_some_and(|end| followed_by_bare_house_number(text, end));
        adj_toponym || settlement_hit
    })
}

/// Returns `true` when `text` contains a concrete house/apartment/office number or 6-digit RF postal index.
#[must_use]
pub(crate) fn has_concrete_house_or_postal(text: &str) -> bool {
    has_house_marker_number(&fold_ru(text))
        || has_six_digit_postal(text)
        || has_place_bare_house_number(text)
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
