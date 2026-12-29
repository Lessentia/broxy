use super::identifier::{is_camel_case_words, is_code_identifier};
use crate::domain::lex::has_credential_prefix;

const MAX_SEGMENTS: usize = 8;

/// Credential recognition runs first. Keep provider prefixes and encoding
/// punctuation out of both fallback grammars even on incomplete values.
pub(super) fn is_public_name(token: &str) -> bool {
    if token.contains(['+', '/', '=']) {
        return false;
    }
    // Test the remaining suffix before splitting: a provider literal can
    // itself end in a dot (SendGrid), including after a qualifier.
    let mut suffix = token;
    for _ in 0..MAX_SEGMENTS {
        if suffix.is_empty() || suffix.starts_with('.') || has_credential_prefix(suffix) {
            return false;
        }
        let Some((_, tail)) = suffix.split_once('.') else {
            return is_code_identifier(token) || is_metadata_slug(token);
        };
        suffix = tail;
    }
    false
}

/// A sequence of words, dates or version components is evidence of metadata.
/// An opaque component or encoding punctuation removes that evidence.
fn is_metadata_slug(token: &str) -> bool {
    let hyphenated = token.contains('-');
    let extension =
        |s: &str| (2..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase());
    // An underscore in a qualifier cannot turn an opaque member into metadata.
    // Only file extensions may follow a non-hyphenated stem (e.g. .tar.gz).
    if !hyphenated && token.split('.').skip(1).any(|part| !extension(part)) {
        return false;
    }
    let filename = token.ends_with("-LICENSE")
        || token
            .rsplit_once('.')
            .is_some_and(|(_, ext)| extension(ext));
    // Dots alone don't make a rejected identifier a metadata slug.
    let mut tags = 0;
    (hyphenated || token.contains('_'))
        && token.split(['-', '_', '.']).all(|part| {
            if filename && is_camel_case_words(part) {
                return true;
            }
            if part.is_empty() || part.len() >= 24 {
                return false;
            }
            let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
            if letters.bytes().all(|b| b.is_ascii_lowercase()) {
                return part.len() - letters.len() <= 8;
            }
            if filename && hyphenated && letters.bytes().all(|b| b.is_ascii_uppercase()) {
                if letters == part {
                    return true;
                }
                // One two-digit catalog tag (w5-C08-20261017.json), never
                // single-digit fragments or a run of numbered tags.
                tags += 1;
                return tags == 1 && letters.len() == 1 && part.len() == 3;
            }
            // Platform/standard identifiers such as mips64el, s390x and w3c contain
            // one internal digit group, with short lowercase names on either side.
            let Some(digit) = part.find(|c: char| c.is_ascii_digit()) else {
                return false;
            };
            let suffix = part
                .get(digit..)
                .unwrap_or("")
                .trim_start_matches(|c: char| c.is_ascii_digit());
            (1..=6).contains(&digit)
                && part
                    .get(..digit)
                    .is_some_and(|head| head.bytes().all(|b| b.is_ascii_lowercase()))
                && (1..=3).contains(&suffix.len())
                && suffix.bytes().all(|b| b.is_ascii_lowercase())
        })
}
