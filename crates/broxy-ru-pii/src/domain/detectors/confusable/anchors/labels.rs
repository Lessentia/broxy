//! Classify a passport label using only its own left and right context.

use super::vocabulary::{PASSPORT_WORDS, PRODUCT_NOUN_PREFIXES};
use super::{is_preceded_by_tech_adj, is_preceded_by_word};
use crate::domain::detectors::context::{context_window, window_has_word};
use regex::Regex;
use std::sync::LazyLock;

// The legacy partial-field patterns can span more than one label. Search
// the original bytes so lowercase expansions cannot shift the last label.
static PASSPORT: LazyLock<Result<Regex, regex::Error>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:(?:загран|тех)?пасп(?:орт|\b)|passport\b)"));

pub(in crate::domain::detectors) fn names_product(text: &str, start: usize, end: usize) -> bool {
    let Ok(labels) = &*PASSPORT else { return false };
    let Some(label) = text
        .get(start..end)
        .and_then(|s| labels.find_iter(s).last())
    else {
        return false;
    };
    let pos = start + label.start();
    let before = context_window(text, pos, pos, 64, 0);
    let after = context_window(text, pos, pos, 0, 64);
    is_preceded_by_tech_adj(&before, before.len())
        || after.starts_with("техпасп")
        || product_noun(&after)
}

pub(super) fn is_query_alias(before: &str) -> bool {
    let Some(statement) = before.rsplit(';').next() else {
        return false;
    };
    (is_preceded_by_word(statement, statement.len(), "как")
        || is_preceded_by_word(statement, statement.len(), "as"))
        && (window_has_word(statement, "выбрать") || window_has_word(statement, "select"))
}

pub(super) fn product_noun(after: &str) -> bool {
    let cap = after.floor_char_boundary(after.len().min(64));
    let Some((noun, rest)) = after
        .get(..cap)
        .and_then(|s| s.split_once(char::is_whitespace))
    else {
        return false;
    };
    let product = rest.trim_start();
    PASSPORT_WORDS.contains(&noun)
        && PRODUCT_NOUN_PREFIXES
            .iter()
            .any(|prefix| product.starts_with(prefix))
}
