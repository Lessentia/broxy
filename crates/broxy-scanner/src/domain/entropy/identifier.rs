//! Bounded, ASCII-only identifier shapes for the entropy fallback.

const MAX_WORD: usize = 16;

enum Word {
    Ordinary,
    Acronym,
}

pub(super) fn is_code_identifier(token: &str) -> bool {
    let qualified = token.contains('.');
    token.split('.').all(|segment| {
        if !(1..=64).contains(&segment.len()) {
            return false;
        }
        if qualified
            && segment.split('_').all(|word| {
                (1..=MAX_WORD).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase())
            })
        {
            return true;
        }
        (qualified || segment.contains('_')) && is_screaming_snake(segment)
            || is_camel_case_words(segment)
    })
}

// Only one version suffix per constant. A single letter may introduce a
// version only in the conventional V2 form.
fn is_screaming_snake(segment: &str) -> bool {
    let mut versions = 0;
    for word in segment.split('_') {
        let stem = word.trim_end_matches(|c: char| c.is_ascii_digit());
        if !(1..=MAX_WORD).contains(&stem.len()) || !stem.bytes().all(|b| b.is_ascii_uppercase()) {
            return false;
        }
        if stem != word {
            versions += 1;
            if versions > 1 || word.len() - stem.len() > 2 || stem.len() == 1 && stem != "V" {
                return false;
            }
        }
    }
    true
}

pub(super) fn is_camel_case_words(segment: &str) -> bool {
    // A 40-byte key can consist entirely of letters. The qualified form
    // also needs its own hex guard since the full token includes dots.
    if !segment.bytes().any(|b| b.is_ascii_uppercase())
        || segment.len() == 40
        || segment.len() >= 32 && segment.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let mut rest = segment;
    let mut words = 0;
    let mut acronyms = 0;
    while let Some((kind, tail)) = next_word(rest) {
        match kind {
            Word::Ordinary => words += 1,
            Word::Acronym => acronyms += 1,
        }
        rest = tail;
    }
    rest.is_empty() && words > 0 && acronyms <= 1 && (words + acronyms) * 3 <= segment.len()
}

// A recognized initialism must end at a word boundary. In particular, "APIx"
// is neither the acronym API nor the start of an ordinary capitalized word.
fn next_word(input: &str) -> Option<(Word, &str)> {
    let (first, tail) = input.split_at_checked(1)?;
    let rest = tail.trim_start_matches(|c: char| c.is_ascii_lowercase());
    if first.as_bytes().first()?.is_ascii_alphabetic()
        && (2..=MAX_WORD).contains(&(input.len() - rest.len()))
    {
        return Some((Word::Ordinary, rest));
    }
    // Longest prefix first: HTTPSConfig starts with HTTPS, HTTPServer with HTTP.
    const ACRONYMS: &[&str] = &[
        "API", "HTTPS", "HTTP2", "HTTP", "IO", "JSON", "RPC", "SQL", "TLS", "URL", "UTF8", "XML",
    ];
    ACRONYMS.iter().find_map(|&word| {
        let rest = input.strip_prefix(word)?;
        (rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_uppercase()))
            .then_some((Word::Acronym, rest))
    })
}
