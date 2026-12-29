/// A sequence of words, dates or version components is evidence of metadata.
/// An opaque component or encoding punctuation removes that evidence.
pub(super) fn is_metadata_slug(token: &str) -> bool {
    let separators = ['/', '-', '_', '.'];
    let filename = token.ends_with("-LICENSE")
        || token.rsplit_once('.').is_some_and(|(_, ext)| {
            (2..=8).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_lowercase())
        });
    let dotted = token.contains('.') && !token.contains(['/', '-', '_']);
    token.contains(separators)
        && token.split(separators).all(|part| {
            if (dotted || filename) && is_camel_case_words(part) {
                return true;
            }
            if part.len() >= 24 {
                return false;
            }
            let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
            if letters.bytes().all(|b| b.is_ascii_lowercase()) {
                return true;
            }
            if filename
                && !letters.is_empty()
                && (letters.bytes().all(|b| b.is_ascii_uppercase()) || is_camel_case_words(part))
            {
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

/// Pure ASCII-letter camelCase or PascalCase identifier words (e.g. `reportDetailByPeriod`),
/// rejecting digits, uppercase runs, and dense alternating case used by random tokens.
pub(super) fn is_camel_case_words(part: &str) -> bool {
    let bytes = part.as_bytes();
    if bytes.len() < 4 || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return false;
    }
    let mut upper_count = 0usize;
    let mut prev_upper = false;
    let mut current_word_len = 0usize;
    let mut min_word_len = usize::MAX;
    for &b in bytes {
        if b.is_ascii_uppercase() {
            if prev_upper {
                return false;
            }
            if current_word_len > 0 {
                min_word_len = min_word_len.min(current_word_len);
            }
            upper_count += 1;
            prev_upper = true;
            current_word_len = 1;
        } else {
            prev_upper = false;
            current_word_len += 1;
        }
    }
    min_word_len = min_word_len.min(current_word_len);
    !prev_upper && upper_count > 0 && min_word_len >= 2 && upper_count * 3 <= bytes.len()
}
