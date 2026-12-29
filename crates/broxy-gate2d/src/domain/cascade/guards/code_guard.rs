//! Code literal, comment, and high-entropy ASCII token guards for the early-exit cascade.

use super::has_unmasked_digit_sequence;
use crate::domain::{
    adjudicate::{
        Genre, has_bsl_code_syntax, has_ru_identity_document, is_clean_1c_query_snippet,
        is_init_surname_or_name, named,
    },
    surface,
};

const BSL_COMMENT_CODE_STARTERS: &[&str] = &[
    "Если",
    "ИначеЕсли",
    "Иначе",
    "КонецЕсли",
    "Для",
    "КонецЦикла",
    "Возврат",
    "Попытка",
    "Исключение",
    "КонецПопытки",
];

const CODE_LITERAL_PII_CUES: &[&str] = &[
    "клиент",
    "пациент",
    "сотрудник",
    "паспорт",
    "снилс",
    "телефон",
    "адрес",
    "фио",
    "зарплат",
    "парол",
    "токен",
];

const COMMENT_PII_CUES: &[&str] = &["клиент", "пациент", "сотрудник", "позвон", "телефон", "фио"];

const QUERY_KEYWORDS: &[&str] = &["ВЫБРАТЬ", "ИЗ", "ГДЕ", "ИТОГИ", "КАК", "В ИЕРАРХИИ"];

/// Detects unmasked high-entropy ASCII tokens anywhere and quoted/commented personal
/// or Cyrillic tokens in code snippets (while permitting pure 1C/BSL/SQL declarations).
#[must_use]
pub fn has_suspicious_code_text_token(text: &str, genre: Genre) -> bool {
    if has_high_entropy_ascii_token(text) {
        return true;
    }
    let code_like = genre == Genre::Code
        || text.contains("//")
        || text.contains("--")
        || text.contains("/*")
        || text.contains('`')
        || text.contains('#');
    if !code_like {
        return false;
    }
    if surface::declaration(text) || is_clean_1c_query_snippet(text) {
        return false;
    }
    let bsl_context = genre == Genre::Code
        && (has_bsl_code_syntax(text)
            || text.contains("Сообщить(")
            || text.contains("Элементы.")
            || text.contains("Запрос.")
            || text.contains("ЗначениеВРеквизитФормы(")
            || text.contains("Справочники.")
            || text.contains("Документы."));
    scan_code_literals_and_comments(text, bsl_context)
}

/// Returns `true` when `text` contains an unmasked high-entropy ASCII token outside armored locks.
#[must_use]
pub(crate) fn has_high_entropy_ascii_token(text: &str) -> bool {
    let locked = if text.contains(['@', '{', '<']) {
        broxy_proxy::domain::gate2_proto::armored_ranges(text)
    } else {
        Vec::new()
    };
    let mut start: Option<usize> = None;
    for (idx, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        let token_char = ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-');
        if token_char {
            start.get_or_insert(idx);
            continue;
        }
        if let Some(a) = start.take()
            && !locked.iter().any(|r| r.start < idx && a < r.end)
            && let Some(tok) = text.get(a..idx)
        {
            let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
            let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
            let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
            if (tok.len() >= 16 && has_digit && has_upper && has_lower)
                || (tok.len() >= 24 && has_digit && (has_upper || has_lower))
            {
                return true;
            }
        }
    }
    false
}

fn is_benign_bsl_commented_code(comment: &str) -> bool {
    let trimmed = comment.trim();
    let Some(first) = trimmed.split(|c: char| !c.is_alphabetic()).next() else {
        return false;
    };
    if !BSL_COMMENT_CODE_STARTERS.contains(&first) || has_unmasked_digit_sequence(trimmed) {
        return false;
    }
    let low = trimmed.to_lowercase().replace('ё', "е");
    if COMMENT_PII_CUES.iter().any(|k| low.contains(k)) {
        return false;
    }
    let (has_p, has_m) = named(trimmed, &[], true);
    !has_p && !has_m
}

fn scan_line_comment(text: &str, body_start: usize, allow_bsl_code: bool) -> (bool, usize) {
    let end = text
        .get(body_start..)
        .and_then(|s| s.find('\n'))
        .map_or(text.len(), |off| body_start + off);
    let suspicious = text.get(body_start..end).is_none_or(|comment| {
        comment.chars().any(char::is_alphabetic)
            && !(allow_bsl_code && is_benign_bsl_commented_code(comment))
    });
    (suspicious, end)
}

fn scan_code_literals_and_comments(text: &str, bsl_context: bool) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        let next = bytes.get(i + 1).copied();
        if (b == b'/' && next == Some(b'/')) || (b == b'-' && next == Some(b'-')) {
            let (bad, end) = scan_line_comment(text, i + 2, b == b'/');
            if bad {
                return true;
            }
            i = end;
            continue;
        }
        if b == b'/' && next == Some(b'*') {
            let Some(rel_end) = text.get(i + 2..).and_then(|s| s.find("*/")) else {
                return true;
            };
            if text
                .get(i + 2..i + 2 + rel_end)
                .is_none_or(|c| c.chars().any(char::is_alphabetic))
            {
                return true;
            }
            i += rel_end + 4;
            continue;
        }
        if b == b'#' {
            let (bad, end) = scan_line_comment(text, i + 1, false);
            if bad {
                return true;
            }
            i = end;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            let Some(rel_end) = text
                .get(i + 1..)
                .and_then(|s| s.as_bytes().iter().position(|&c| c == b))
            else {
                return true;
            };
            let Some(literal) = text.get(i + 1..i + 1 + rel_end) else {
                return true;
            };
            if is_suspicious_code_literal(literal, b == b'"' && bsl_context) {
                return true;
            }
            i += rel_end + 2;
            continue;
        }
        i += text
            .get(i..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
    }
    false
}

fn is_suspicious_code_literal(literal: &str, allow_clean_bsl_ui: bool) -> bool {
    if literal.chars().any(|c| !c.is_ascii() && c.is_alphabetic()) {
        if allow_clean_bsl_ui {
            if QUERY_KEYWORDS.iter().any(|k| literal.contains(k)) {
                return false;
            }
            if literal.chars().count() <= 64
                && !literal.contains(['@', '\n'])
                && !has_unmasked_digit_sequence(literal)
                && !has_ru_identity_document(literal)
            {
                let low = literal.to_lowercase().replace('ё', "е");
                if !CODE_LITERAL_PII_CUES.iter().any(|k| low.contains(k)) {
                    let (has_p, has_m) = named(literal, &[], false);
                    let has_surname = low
                        .split(|c: char| !c.is_alphabetic())
                        .filter(|w| !w.is_empty())
                        .any(is_init_surname_or_name);
                    if !has_p && !has_m && !has_surname {
                        return false;
                    }
                }
            }
        }
        return true;
    }
    if literal.contains(['@', ':']) || literal.len() > 24 {
        return true;
    }
    if literal.split_whitespace().count() >= 2 {
        return true;
    }
    has_unmasked_digit_sequence(literal)
}
