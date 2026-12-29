use super::identifier::{is_camel_case_words, is_code_identifier};

/// Credential recognition runs first. Keep provider prefixes and encoding
/// punctuation out of both fallback grammars even on incomplete values.
pub(super) fn is_public_name(token: &str) -> bool {
    const RESERVED: &[&str] = &[
        "AKIA",
        "ASIA",
        "eyJ",
        "ghp_",
        "github_pat_",
        "sk-",
        "sk_live_",
        "sk_test_",
        "xoxb-",
    ];
    if token.contains(['+', '/', '='])
        || token
            .split('.')
            .any(|part| RESERVED.iter().any(|prefix| part.starts_with(prefix)))
    {
        return false;
    }
    // A lowercase extension must not turn a rejected qualified symbol back
    // into independent underscore-delimited filename fragments.
    if !token.contains('-')
        && (token.contains('.') || token.bytes().any(|b| b.is_ascii_uppercase()))
    {
        return is_code_identifier(token);
    }
    is_metadata_slug(token)
}

/// A sequence of words, dates or version components is evidence of metadata.
/// An opaque component or encoding punctuation removes that evidence.
fn is_metadata_slug(token: &str) -> bool {
    let separators = ['-', '_', '.'];
    let filename = token.ends_with("-LICENSE")
        || token.rsplit_once('.').is_some_and(|(_, ext)| {
            (2..=8).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_lowercase())
        });
    token.contains(separators)
        && token.split(separators).all(|part| {
            if filename && is_camel_case_words(part) {
                return true;
            }
            if part.len() >= 24 {
                return false;
            }
            let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
            if letters.bytes().all(|b| b.is_ascii_lowercase()) {
                return true;
            }
            if filename && letters.bytes().all(|b| b.is_ascii_uppercase()) {
                return true;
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
