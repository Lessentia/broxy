//! A number in an explicitly named field is sensitive even when a digit is mistyped.
//! Never infer a valid checksum or a legal identity from this fallback.
mod gate;

use crate::domain::detectors::context::{is_left_boundary, is_right_boundary};
use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};
use RuEntityKind::*;
use regex::Regex;
use std::sync::LazyLock;

const RULES: &[(RuEntityKind, &str, &str)] = &[
    (
        PassportRf,
        r"данные паспорта|реквизиты паспорта|паспортные данные",
        r"серия\s*[0-9]{4}[, ]+номер\s*[0-9]{6}",
    ),
    (
        PassportRf,
        r"паспорт\w*|пасп\b\.?(?:\s+рф)?|документ\w*|загранпаспорт\w*|загранпасп\b\.?",
        r"[0-9]{2}[^\w\n\r]{0,2}[0-9]{2}[^\w\n\r]{1,3}[0-9]{6}",
    ),
    (
        IdentityDocument,
        r"в\s*/?\s*у|права|водител\w*\s+удостоверени\w*|вод\b\.?\s+(?:уд\b\.?|удостоверени\w*)",
        r"[0-9]{2}[ \-–—:./*]?(?:[а-яёa-z]{2}|[0-9]{2})[ ,№:\-–—./*]*(?:номер\s*)?[0-9]{6}",
    ),
    (
        IdentityDocument,
        r"военн\w*\s+билет\w*|военник\w*|номер военного билета|в\s*/\s*б|билет\w*",
        r"[а-яёa-z]{2}[ \-–—*./:]?[0-9]{2}[ \-–—*./:]?[0-9]{5}",
    ),
    (
        IdentityDocument,
        r"(?:свидетельств\w*|свид\b\.?|св-во)\s+о\s+рожд\w*\.?",
        r"[ivxlcdm]{1,4}[^\w\n\r]{1,3}[а-яё]{2}[^\w\n\r]{1,4}[0-9]{6}",
    ),
    (
        OmsPolicy,
        r"омс|oms|полис(?:а|у|ом|е|ы|ов|ам|ами|ах)?\b(?:\s+омс)?|енп",
        r"[0-9]{4}(?:[ \-–—:/.]{0,2}|[а-яёa-z])[0-9]{4}(?:[ \-–—:/.]{0,2}|[а-яёa-z])[0-9]{4}(?:[ \-–—:/.]{0,2}|[а-яёa-z])?[0-9]{4}",
    ),
    (
        PassportRf,
        r"(?:паспорт\w*|пасп\b\.?)[^0-9\n.;]{0,40}\b(?:серия|серию|серии|сер\b\.?)",
        r"[0-9]{4}",
    ),
    (
        PassportRf,
        r"(?:паспорт\w*|пасп\b\.?)[^0-9\n.;]{0,40}(?:\b(?:номер|ном\b\.?)|№)",
        r"[0-9]{6}",
    ),
    (
        InnPerson,
        r"инн",
        r"[0-9]{2}(?:[а-яёa-z -]{1,2}[0-9]{2,3}){4}",
    ),
    (
        BirthDate,
        r"дат[аыу]?\s+рожд\w*|родил(?:ся|ась)|д\.?\s*р\.?|день рождения|born|dob",
        r"(?:[0-3]?[0-9][./-][01]?[0-9][./-](?:19|20)[0-9]{2}|(?:19|20)[0-9]{2}-[01][0-9]-[0-3][0-9])",
    ),
    (
        BankAccountSettlement,
        r"р\s*/\s*с|расч[её]тн\w*\s+сч[её]т\w*|сч[её]т получателя",
        r"[0-9](?:[ \t-]?[0-9]){19}",
    ),
    (
        PassportRf,
        r"паспорт\w*(?:\s+рф)?|пасп\b\.?(?:\s+рф)?|серия паспорта|passport",
        r"(?:(?:сери[яюи]|сер\.?)\s*)?[0-9]{2}[ -]?[0-9]{2}(?:[\s,№:-]*(?:\b(?:номер|ном\.?)|№)?[\s:№-]*)[0-9]{6}",
    ),
    (
        PassportRf,
        r"сери[яюи]\s+паспорта|(?:паспорт\w*|пасп\b\.?)[, :]*\b(?:серия|серии|сер\b\.?)",
        r"[0-9]{4}",
    ),
    (
        PassportRf,
        r"номер паспорта|(?:паспорт\w*|пасп\b\.?)[, :]*(?:\b(?:номер|ном\b\.?)|№)",
        r"[0-9]{6}",
    ),
    (
        PhoneRf,
        r"для обратной связи|для связи|тел(?:ефон\w*)?\.?|мобил\w*|звони\w*|контакт\w*|ватсап\w*|whatsapp|telegram|телеграм\w*|перезвон\w*|набер\w*|смс|sms",
        r"(?:\+?[0-9]{1,3}[ \-–—]?)?\(?[0-9]{3}\)?[ \-–—]?[0-9]{3}[ \-–—]?[0-9]{2}[ \-–—]?[0-9]{2}",
    ),
    (
        PhoneRf,
        r"номер\w*",
        r"(?:\+[0-9]{1,3}[ \-–—]?)?\(?[0-9]{3}\)?[ \-–—][0-9]{3}[ \-–—][0-9]{2}[ \-–—][0-9]{2}",
    ),
    (
        Snils,
        r"снилс\w*|snils|страх\b\.?\s+(?:свид\b\.?|свидетельств\w*)",
        r"[0-9]{3}[^\w\n\r]{0,3}[0-9]{3}[^\w\n\r]{0,3}[0-9]{3}[^\w\n\r]{0,3}[0-9]{2}",
    ),
    (InnPerson, r"инн(?:\s+физлица)?", r"[0-9]{12}"),
    (
        IdentityDocument,
        r"карт\w*|card|visa|mastercard",
        r"[0-9]{4}(?:[^\w\n\r]{1,3}[0-9]{4}){3}\b\}?",
    ),
    (
        NetworkAddress,
        r"ip(?:v[46])?(?:[- ]?адрес\w*)?|айпи|с адреса|хост\w*|адрес(?: подключения)?|сервер\w*|узла|узел|соединение с|подключение к|подключен\w*\s+с|вход с",
        r"(?:[0-9]{1,3}(?:\s*\.\s*[0-9]{1,3}){3}|[a-f0-9]{1,4}(?::[a-f0-9]{0,4}){2,7}:[a-f0-9]{1,4})",
    ),
];

static PATTERNS: LazyLock<Result<Vec<(RuEntityKind, Regex)>, regex::Error>> = LazyLock::new(|| {
    RULES
        .iter()
        .map(|&(kind, key, value)| {
            let middle = if !matches!(kind, BirthDate | NetworkAddress)
                && !matches!(value, r"[0-9]{4}" | r"[0-9]{6}")
            {
                r"(?:[а-яёa-z, :№«»—–\-()/]{0,52}?)"
            } else {
                ""
            };
            let suffix = if value.ends_with(r"\}?") { "" } else { r"\b" };
            let pattern = format!(
                r#"(?i)\b(?:{key})[\s:=№,—–\-"']{{0,12}}(?:(?:клиента|гражданина|для связи|номер|серия|сер\.?|пользователя|мой|моя|мои|его|у меня|указано|указан|указаны|такой|владельца|получателя|для входа|для доступа|отправителя|посетителя|россии|рф)[\s:=№,—–\-"']{{1,8}})?{middle}(?P<value>{value}){suffix}"#
            );
            Ok((kind, Regex::new(&pattern)?))
        })
        .collect()
});

static SERIES_PAIR: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:сери(?:я|ю|и|ей)|сер\.)[\s:=№—–\-]{0,8}(?P<s4>[0-9]{2}[ -]?[0-9]{2})[\s,;—–\-]{1,6}(?:\b(?:номер|ном\b\.?)|№)[\s:=№—–\-]{0,8}(?P<n6>[0-9]{6})\b",
    )
});

static MIL_SPLIT_PAIR: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?P<n7>[0-9]{7})[\s,;—–\-]{1,6}сери(?:я|ю|и|ей)[\s:=№—–\-]{0,8}(?P<s2>[а-яё]{2})\b",
    )
});

static FORMATTED_PHONES: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
    Regex::new(
        r"(?:\+[1-9][0-9]{0,2}[ \-–—]\(?[0-9]{2,3}\)?[ \-–—][0-9]{3}[ \-–—][0-9]{2}[ \-–—][0-9]{2}|\b[3489][0-9]{2}[ \-–—][0-9]{3}[ \-–—][0-9]{2}[ \-–—][0-9]{2})\b",
    )
});

pub(super) fn scan(text: &str, out: &mut Vec<DetectedRuSpan>) {
    super::ip::scan(text, out);
    if !text.as_bytes().iter().any(u8::is_ascii_digit) {
        return;
    }
    scan_formatted_phones(text, out);
    if !text.is_ascii() {
        scan_bare_military_id(text, out);
    }
    let mask = gate::match_mask(text);
    if mask == 0 {
        return;
    }
    if (mask & gate::BIT_CONFUSABLE) != 0 {
        super::confusable::scan(text, out);
    }
    if (mask & gate::BIT_SERIES_PAIR) != 0
        && let Ok(pair) = &*SERIES_PAIR
        && pair.is_match(text)
    {
        for cap in pair.captures_iter(text) {
            for name in ["s4", "n6"] {
                if let Some(m) = cap.name(name) {
                    push_context(out, m.start(), m.end(), PassportRf);
                }
            }
        }
    }
    if (mask & gate::BIT_MIL_SPLIT_PAIR) != 0
        && let Ok(pair) = &*MIL_SPLIT_PAIR
        && pair.is_match(text)
    {
        for cap in pair.captures_iter(text) {
            for name in ["n7", "s2"] {
                if let Some(m) = cap.name(name) {
                    push_context(out, m.start(), m.end(), IdentityDocument);
                }
            }
        }
    }
    let Ok(rules) = &*PATTERNS else { return };
    for (idx, (kind, pattern)) in rules.iter().enumerate() {
        if (mask & gate::rule_bit(idx)) == 0 || !pattern.is_match(text) {
            continue;
        }
        for value in pattern.captures_iter(text).filter_map(|c| c.name("value")) {
            let mut end = value.end();
            let raw = value.as_str();
            if raw.ends_with('}') && !raw.contains('{') {
                end = end.saturating_sub(1);
            }
            if *kind == InnPerson && raw.bytes().filter(u8::is_ascii_digit).count() != 12 {
                continue;
            }
            push_context(out, value.start(), end, *kind);
        }
    }
}

fn scan_bare_military_id(text: &str, out: &mut Vec<DetectedRuSpan>) {
    if text.is_ascii() || text.len() < 11 {
        return;
    }
    let bytes = text.as_bytes();
    for (start, ch) in text.char_indices() {
        if !is_upper_cyrillic(ch) {
            continue;
        }
        let digits_start = start + 4;
        let end = digits_start + 7;
        let Some(digit_bytes) = bytes.get(digits_start..end) else {
            break;
        };
        if !digit_bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Some(c1) = text.get(start + 2..).and_then(|s| s.chars().next()) else {
            continue;
        };
        if is_upper_cyrillic(c1) && is_left_boundary(text, start) && is_right_boundary(text, end) {
            push_context(out, start, end, IdentityDocument);
        }
    }
}

fn scan_formatted_phones(text: &str, out: &mut Vec<DetectedRuSpan>) {
    if !has_formatted_phone_candidate(text) {
        return;
    }
    let Ok(re) = &*FORMATTED_PHONES else { return };
    for m in re.find_iter(text) {
        if is_left_boundary(text, m.start()) && is_right_boundary(text, m.end()) {
            push_context(out, m.start(), m.end(), PhoneRf);
        }
    }
}

fn has_formatted_phone_candidate(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 13 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let rem = bytes.len().saturating_sub(idx);
        if b == b'+'
            && rem >= 15
            && bytes
                .get(idx + 1)
                .is_some_and(|d| matches!(d, b'1'..=b'9'))
        {
            return true;
        }
        if matches!(b, b'3' | b'4' | b'8' | b'9')
            && rem >= 13
            && bytes.get(idx + 1).is_some_and(u8::is_ascii_digit)
            && bytes.get(idx + 2).is_some_and(u8::is_ascii_digit)
            && has_phone_sep_then_digit(bytes, idx + 3)
        {
            return true;
        }
    }
    false
}

fn has_phone_sep_then_digit(bytes: &[u8], pos: usize) -> bool {
    match bytes.get(pos).copied() {
        Some(b' ' | b'-') => bytes.get(pos + 1).is_some_and(u8::is_ascii_digit),
        Some(0xE2) => {
            bytes.get(pos + 1).copied() == Some(0x80)
                && matches!(bytes.get(pos + 2).copied(), Some(0x93 | 0x94))
                && bytes.get(pos + 3).is_some_and(u8::is_ascii_digit)
        }
        _ => false,
    }
}

fn is_upper_cyrillic(ch: char) -> bool {
    ('А'..='Я').contains(&ch) || ch == 'Ё'
}

fn push_context(out: &mut Vec<DetectedRuSpan>, start: usize, end: usize, kind: RuEntityKind) {
    out.push(DetectedRuSpan {
        start,
        end,
        kind,
        basis: DetectionBasis::ContextVerified,
        canonical_key: None,
    });
}
