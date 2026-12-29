//! Bounded, ASCII-only identifier shapes for the entropy fallback.

const MAX_WORD: usize = 16;
const MAX_SEGMENT: usize = 64;

enum Word {
    Ordinary,
    Acronym,
}

fn is_lower_snake(segment: &str) -> bool {
    segment.len() <= MAX_SEGMENT
        && segment.split('_').all(|word| {
            (1..=MAX_WORD).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase())
        })
}

fn is_upper_word(word: &str) -> bool {
    (1..=MAX_WORD).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_uppercase())
}

pub(super) fn is_code_identifier(token: &str) -> bool {
    // A constant can carry one version digit across the entire path.
    if token.contains('_') && token.bytes().filter(u8::is_ascii_digit).nth(1).is_some() {
        return false;
    }
    let Some((path, member)) = token.rsplit_once('.') else {
        return is_camel_case_words(token) || is_screaming_snake(token);
    };
    if !path
        .split('.')
        .all(|s| is_lower_snake(s) || is_camel_case_words(s))
    {
        return false;
    }
    // A bare uppercase member needs a type-like owner, e.g. TimeUnit.MILLISECONDS.
    is_lower_snake(member)
        || is_camel_case_words(member)
        || is_screaming_snake(member)
        || is_upper_word(member) && path.rsplit('.').next().is_some_and(is_camel_case_words)
}

// Versions belong to short stems such as HTTP2, GATE2 or V2.
fn is_screaming_snake(segment: &str) -> bool {
    segment.len() <= MAX_SEGMENT
        && segment.contains('_')
        && segment.split('_').all(|word| {
            let stem = word.trim_end_matches(|c: char| c.is_ascii_digit());
            is_upper_word(stem)
                && (stem == word
                    || word.len() == stem.len() + 1
                        && (stem == "V" || (2..=5).contains(&stem.len())))
        })
}

pub(super) fn is_camel_case_words(segment: &str) -> bool {
    // A 40-byte key can consist entirely of letters. The qualified form
    // also needs its own hex guard since the full token includes dots.
    if segment.len() > MAX_SEGMENT
        || !segment.bytes().any(|b| b.is_ascii_uppercase())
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
