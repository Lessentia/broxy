//! Residual-clause check and proper-name anchor detection.

mod scan;

use super::eponym::{
    is_public_medical_catalog_line, is_verified_form_column_header, line_dosage_head_end,
};
use super::leading_medical_catalog_code_end;
use super::lexicon::{
    at_sentence_start, is_institutional_cap, is_non_name_sentence_starter, is_short_asian_caps,
};
use scan::NameScanState;

fn is_legal_number_n(word: &str, text: &str, end: usize) -> bool {
    word == "N"
        && text.get(end..).is_some_and(|rest| {
            rest.trim_start_matches([' ', '\u{a0}'])
                .starts_with(|ch: char| ch.is_ascii_digit())
        })
}

fn toggle_quote(quote: &mut Option<char>, delim: char) {
    *quote = if *quote == Some(delim) {
        None
    } else {
        quote.or(Some(delim))
    };
}

/// Updates code quote tracking; returns `Some(next_i)` when a doubled `""` quote is consumed.
fn step_code_quote(c: char, i: usize, bytes: &[u8], quote: &mut Option<char>) -> Option<usize> {
    if c == '"' && bytes.get(i + 1) == Some(&b'"') {
        toggle_quote(quote, '"');
        return Some(i + 2);
    }
    if matches!(c, '"' | '\'') {
        toggle_quote(quote, c);
    }
    None
}

fn next_horizontal_word(text: &str, end: usize) -> Option<&str> {
    let rest = text.get(end..)?;
    let ws: usize = rest
        .chars()
        .take_while(|c| matches!(c, ' ' | '\t' | '\u{a0}'))
        .map(char::len_utf8)
        .sum();
    if ws == 0 {
        return None;
    }
    let tail = rest.get(ws..)?;
    let len: usize = tail
        .chars()
        .take_while(|c| c.is_alphabetic() || matches!(c, '-' | '‑' | '–'))
        .map(char::len_utf8)
        .sum();
    (len > 0).then(|| tail.get(..len)).flatten()
}

fn initial_scan_skip(text: &str, is_code: bool) -> usize {
    if is_code {
        let trimmed = text.trim_start();
        if trimmed.starts_with("\"ВЫБРАТЬ") && text.contains("\n|") {
            return text.len() - trimmed.len() + 1;
        }
        return 0;
    }
    if is_verified_form_column_header(text) {
        return text.len();
    }
    if let Some(end) = line_dosage_head_end(text, 0) {
        return end;
    }
    if is_public_medical_catalog_line(text)
        && let Some(cat_end) = leading_medical_catalog_code_end(text)
        && let Some(tail) = text.get(cat_end..)
    {
        let ws1 = tail.len() - tail.trim_start().len();
        let after_ws1 = tail.get(ws1..).unwrap_or("");
        let dash = after_ws1
            .chars()
            .next()
            .filter(|c| matches!(c, '-' | '–' | '—'))
            .map_or(0, char::len_utf8);
        let after_dash = after_ws1.get(dash..).unwrap_or("");
        let ws2 = after_dash.len() - after_dash.trim_start().len();
        return cat_end + ws1 + dash + ws2;
    }
    0
}

pub(crate) fn named(text: &str, locked: &[std::ops::Range<usize>], is_code: bool) -> (bool, bool) {
    let mut state = NameScanState::new();
    let mut start = None;
    let mut quote: Option<char> = None;
    let mut in_comment = false;
    let bytes = text.as_bytes();
    let mut skip_until = initial_scan_skip(text, is_code);
    for (i, c) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if i < skip_until {
            continue;
        }
        if is_code && quote.is_none() && c == '/' && bytes.get(i + 1) == Some(&b'/') {
            in_comment = true;
        }
        if c.is_alphabetic() {
            start.get_or_insert(i);
            continue;
        }
        if start.is_some()
            && matches!(c, '-' | '‑' | '–')
            && text
                .get(i + c.len_utf8()..)
                .and_then(|s| s.chars().next())
                .is_some_and(char::is_alphabetic)
        {
            continue;
        }
        if let Some(a) = start.take() {
            if locked.iter().any(|r| r.start < i && a < r.end) {
                state.reset_run();
                state.initial = false;
                continue;
            }
            let Some(word) = text.get(a..i) else {
                return (true, true);
            };
            if is_legal_number_n(word, text, i) {
                state.reset_run();
                continue;
            }
            let next_word = next_horizontal_word(text, i);
            state.record_word(
                word,
                next_word,
                is_code,
                is_code && quote.is_none() && !in_comment,
            );
        }
        if is_code
            && !in_comment
            && let Some(next_i) = step_code_quote(c, i, bytes, &mut quote)
        {
            skip_until = next_i;
            state.initial = true;
            state.reset_run();
            continue;
        }
        if c == '\n' {
            in_comment = false;
            if !is_code && let Some(end) = line_dosage_head_end(text, i + 1) {
                skip_until = end;
            }
        }
        let next_is_code_char = text
            .get(i + c.len_utf8()..)
            .and_then(|s| s.chars().next())
            .is_some_and(char::is_alphanumeric);
        if c.is_ascii_digit() || c == ';' {
            state.initial = false;
            state.reset_run();
        } else if (c == '.' && !next_is_code_char)
            || matches!(c, '!' | '?' | ':' | '\n' | '«' | '"' | '\'' | '=' | '>')
        {
            state.initial = true;
            state.reset_run();
        } else if !matches!(c, ' ' | '\t' | '\u{a0}' | '-' | '‑' | '–') {
            state.reset_run();
        }
    }
    state.result()
}

/// Returns `true` when at least one `Person` hit intersects a string literal
/// (`"..."`, `'...'`) or line comment (`//...`, `--...`) in `text`.
pub(crate) fn has_code_text_person_hit(text: &str, hits: &[crate::domain::wire::Hit]) -> bool {
    let ranges = code_text_ranges(text);
    if ranges.is_empty() {
        return false;
    }
    hits.iter().any(|h| {
        h.kind == crate::domain::wire::Kind::Person
            && !h.substring.is_empty()
            && text.match_indices(&h.substring).any(|(start, slice)| {
                let end = start + slice.len();
                ranges.iter().any(|r| r.start < end && start < r.end)
            })
    })
}

fn code_text_ranges(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut ranges = Vec::new();
    let mut quote: Option<(char, usize)> = None;
    let mut comment_start: Option<usize> = None;
    let bytes = text.as_bytes();
    for (i, c) in text.char_indices() {
        if let Some(cs) = comment_start {
            if c == '\n' {
                ranges.push(cs..i);
                comment_start = None;
            }
            continue;
        }
        if let Some((q, qs)) = quote {
            if c == q {
                ranges.push(qs..i + c.len_utf8());
                quote = None;
            }
            continue;
        }
        let line_comment = (c == '/' && bytes.get(i + 1) == Some(&b'/'))
            || (c == '-' && bytes.get(i + 1) == Some(&b'-'));
        if line_comment {
            comment_start = Some(i);
        } else if matches!(c, '"' | '\'') {
            quote = Some((c, i));
        }
    }
    if let Some(cs) = comment_start {
        ranges.push(cs..text.len());
    }
    if let Some((_, qs)) = quote {
        ranges.push(qs..text.len());
    }
    ranges
}

const MONTHS: &[&str] = &[
    "января",
    "февраля",
    "марта",
    "апреля",
    "мая",
    "июня",
    "июля",
    "августа",
    "сентября",
    "октября",
    "ноября",
    "декабря",
];

const NON_PERSON_ACRONYMS: &[&str] = &[
    "ссср",
    "тасс",
    "нато",
    "гбуз",
    "фгбу",
    "рсфср",
    "вгтрк",
    "мгимо",
    "вцспс",
    "кпсс",
    "юнеско",
    "фифа",
    "уефа",
    "нхл",
    "кхл",
    "мчс",
    "гибдд",
    "фссп",
    "росстат",
    "хмао",
    "янао",
    "скфо",
    "сзфо",
    "еаэс",
    "одкб",
];

/// Returns `true` when residual text after blanking redacted names holds no
/// symbol evidence, no non-calendar digits, and no capitalized words outside
/// known institutional nouns, short acronyms, or sentence-initial non-name starters.
#[must_use]
pub fn harmless_residual(text: &str) -> bool {
    if text.contains(['@', '#', '%', '=', ':', '{', '}']) {
        return false;
    }
    let mut start = None;
    for (i, c) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if c.is_alphanumeric() {
            start.get_or_insert(i);
            continue;
        }
        if let Some(a) = start.take() {
            let Some(token) = text.get(a..i) else {
                return false;
            };
            if token.contains(char::is_numeric) {
                if !is_calendar_number(text, a, i, token) {
                    return false;
                }
            } else if token.starts_with(char::is_uppercase) && !is_benign_cap(text, a, token) {
                return false;
            }
        }
    }
    true
}

fn is_benign_cap(text: &str, a: usize, token: &str) -> bool {
    if is_institutional_cap(token) {
        return true;
    }
    if at_sentence_start(text, a) && is_non_name_sentence_starter(token) {
        return true;
    }
    let len = token.chars().count();
    if token.chars().all(char::is_uppercase) {
        if (2..=3).contains(&len) {
            return !is_short_asian_caps(token);
        }
        let low = token.to_lowercase().replace('ё', "е");
        return NON_PERSON_ACRONYMS.contains(&low.as_str());
    }
    false
}

fn is_calendar_number(text: &str, a: usize, b: usize, token: &str) -> bool {
    if !token.bytes().all(|x| x.is_ascii_digit()) {
        return false;
    }
    let touches_dot_slash = text.get(..a).is_some_and(|p| p.ends_with(['.', '/']))
        || text
            .get(b..)
            .is_some_and(|s| s.starts_with(['.', '/', '%']));
    if touches_dot_slash {
        return false;
    }
    let next_word = text
        .get(b..)
        .and_then(|s| s.split_whitespace().next())
        .map(|w| w.trim_matches(|c: char| !c.is_alphabetic()).to_lowercase());
    let Ok(val) = token.parse::<u16>() else {
        return false;
    };
    if token.len() == 4 && (1800..=2099).contains(&val) {
        return !text.get(..a).is_some_and(|p| p.ends_with([',', ':']))
            && !text.get(b..).is_some_and(|s| s.starts_with(['%']));
    }
    (1..=31).contains(&val) && next_word.as_deref().is_some_and(|w| MONTHS.contains(&w))
}
