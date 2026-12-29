//! 1C query language and BSL object dot-statement syntax helpers for `Genre::Code`.

use super::scan_unquoted_camel_and_prose;

const QUERY_PIPE_CLAUSES: &[&str] = &[
    "ИЗ",
    "ГДЕ",
    "ИТОГИ",
    "УПОРЯДОЧИТЬ",
    "СГРУППИРОВАТЬ",
    "ТОГДА",
    "ИНАЧЕ",
    "ПОМЕСТИТЬ",
    "ЛЕВОЕ",
    "КОНЕЦ",
];

const BSL_OBJECT_ROOTS: &[&str] = &[
    "Объект",
    "Движения",
    "Запрос",
    "Элементы",
    "Регистр",
    "Справочник",
    "Документ",
];

fn has_1c_dotted_field(text: &str) -> bool {
    for (dot, _) in text.match_indices('.') {
        let left_ok = text
            .get(..dot)
            .and_then(|s| s.chars().next_back())
            .is_some_and(|c| ('а'..='я').contains(&c) || ('А'..='Я').contains(&c) || c == '_');
        let right_ok = text
            .get(dot + 1..)
            .and_then(|s| s.chars().next())
            .is_some_and(|c| ('А'..='Я').contains(&c) || c == 'Ё');
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

/// Detects genuine multiline 1C query language blocks while strictly rejecting Russian prose tables.
pub(crate) fn has_1c_query_syntax(text: &str) -> bool {
    let trimmed = text.trim_start();
    let has_pipe_clause = text.lines().skip(1).any(|line| {
        line.strip_prefix('|').is_some_and(|body| {
            let first = body.split_whitespace().next().unwrap_or("");
            QUERY_PIPE_CLAUSES.contains(&first)
        })
    });
    let starts_select = (trimmed.starts_with("\"ВЫБРАТЬ") || trimmed.starts_with("|ВЫБРАТЬ"))
        && text.contains("\n|");
    if !starts_select && !has_pipe_clause {
        return false;
    }
    let has_structure = has_1c_dotted_field(text)
        || text.contains(" КАК ")
        || text.contains("ЕСТЬNULL(")
        || text.contains(" В ИЕРАРХИИ(");
    if !has_structure {
        return false;
    }
    let (_, has_prose_bigram, _) = scan_unquoted_camel_and_prose(text);
    !has_prose_bigram
}

/// Pure 1C query language fragment with zero comments, zero `@`, zero 4-digit runs,
/// and zero surname-like tokens inside `""...""` literals.
#[must_use]
pub(crate) fn is_clean_1c_query_snippet(text: &str) -> bool {
    if !has_1c_query_syntax(text) {
        return false;
    }
    if text.contains("//")
        || text.contains("--")
        || text.contains("/*")
        || text.contains('@')
        || text.contains('{')
        || !broxy_proxy::domain::gate2_proto::armored_ranges(text).is_empty()
        || super::super::has_ru_identity_document(text)
    {
        return false;
    }
    if text
        .split(|c: char| !c.is_ascii_digit())
        .any(|run| run.len() >= 4)
    {
        return false;
    }
    let mut rest = text;
    while let Some(open) = rest.find("\"\"") {
        let after = rest.get(open + 2..).unwrap_or("");
        let Some(close) = after.find("\"\"") else {
            return false;
        };
        let literal = after.get(..close).unwrap_or("");
        if literal.len() > 60 || literal.contains('\n') {
            return false;
        }
        if literal.split_whitespace().any(|w| {
            w.starts_with(char::is_uppercase)
                && super::super::lexicon::is_init_surname_or_name(
                    &w.to_lowercase().replace('ё', "е"),
                )
        }) {
            return false;
        }
        rest = after.get(close + 2..).unwrap_or("");
    }
    let stripped = text.trim_start().strip_prefix('"').unwrap_or(text);
    let no_doubled = stripped.replace("\"\"", "");
    let after_trailing = no_doubled
        .trim_end()
        .strip_suffix("\";")
        .unwrap_or(&no_doubled);
    !after_trailing.contains('"')
}

/// Detects clean single-line BSL control-flow headers (`Если тест.Сумма <> 0 Тогда`,
/// `//Если НЕ ВыполнитьЗагрузку(...) Тогда`) with zero Russian prose bigrams.
pub(super) fn has_bsl_control_header(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.contains(['\n', '\r']) {
        return false;
    }
    let body = trimmed.strip_prefix("//").map_or(trimmed, str::trim_start);
    let low = body.to_lowercase().replace('ё', "е");
    let control_shape = ((low.starts_with("если ") || low.starts_with("иначеесли "))
        && low.ends_with(" тогда"))
        || (low.starts_with("для каждого ") && low.ends_with(" цикл"));
    if !control_shape {
        return false;
    }
    let has_op = body.contains("<>")
        || body.contains('=')
        || body.contains('>')
        || body.contains('<')
        || body.contains('(')
        || has_1c_dotted_field(body);
    if !has_op {
        return false;
    }
    let (_, has_prose_bigram, _) = scan_unquoted_camel_and_prose(body);
    !has_prose_bigram
}

/// Detects clean single-line BSL object dot-calls and boolean/null assignments
/// (`Объект.Транзакции.Очистить();`, `Движения.Взаиморасчеты.Записывать = Истина;`).
pub(super) fn has_bsl_object_dot_statement(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.contains(['\n', '\r']) || !trimmed.ends_with(';') {
        return false;
    }
    let body = trimmed.trim_end_matches(';').trim_end();
    let Some((lhs, rhs)) = body.split_once('=').or_else(|| body.split_once('(')) else {
        return false;
    };
    let lhs_t = lhs.trim();
    let Some(first_seg) = lhs_t.split('.').next() else {
        return false;
    };
    let root_ok = BSL_OBJECT_ROOTS.iter().any(|r| first_seg.starts_with(r));
    let seg_count = lhs_t.split('.').count();
    let ident_ok = lhs_t
        .split('.')
        .all(|s| !s.is_empty() && s.chars().all(|c| c.is_alphabetic() || c == '_'));
    if !root_ok || seg_count < 3 || !ident_ok {
        return false;
    }
    if body.contains('=') {
        matches!(
            rhs.trim().to_lowercase().as_str(),
            "истина" | "ложь" | "неопределено" | "0" | "1"
        )
    } else {
        rhs.ends_with(')') && !rhs.contains(['"', '\''])
    }
}
