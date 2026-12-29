use super::super::tables::{LATIN_DIGRAPHS, latin_single_to_cyr};

/// Transliterates one Latin word to Cyrillic preserving title/upper case.
#[must_use]
pub fn translit_latin_word_to_cyr(word: &str) -> String {
    if word.is_empty() {
        return String::new();
    }
    let title_case = word.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && word.bytes().skip(1).all(|b| b.is_ascii_lowercase());
    let all_upper = word.len() >= 2 && word.bytes().all(|b| b.is_ascii_uppercase());
    let low = word.to_ascii_lowercase();
    let mut cyr = String::with_capacity(word.len() * 2);
    let mut i = 0usize;
    while let Some(rest) = low.get(i..) {
        if rest.is_empty() {
            break;
        }
        if let Some((dg, rep)) = LATIN_DIGRAPHS.iter().find(|(dg, _)| rest.starts_with(dg)) {
            cyr.push_str(rep);
            i += dg.len();
            continue;
        }
        let Some(first) = rest.chars().next() else {
            break;
        };
        if let Ok(b) = u8::try_from(first)
            && let Some(rep) = latin_single_to_cyr(b)
        {
            cyr.push_str(rep);
        } else {
            cyr.push(first);
        }
        i += first.len_utf8();
    }
    if all_upper {
        cyr.to_uppercase()
    } else if title_case {
        let mut chars = cyr.chars();
        let Some(head) = chars.next() else {
            return cyr;
        };
        let mut titled = head.to_uppercase().to_string();
        titled.push_str(chars.as_str());
        titled
    } else {
        cyr
    }
}

pub(super) fn translit_latin_span(span: &str) -> String {
    let mut out = String::with_capacity(span.len() * 2);
    let mut start: Option<usize> = None;
    for (idx, ch) in span
        .char_indices()
        .chain(std::iter::once((span.len(), ' ')))
    {
        if ch.is_ascii_alphabetic() {
            start.get_or_insert(idx);
            continue;
        }
        if let Some(a) = start.take()
            && let Some(word) = span.get(a..idx)
        {
            out.push_str(&translit_latin_word_to_cyr(word));
        }
        if idx < span.len() {
            out.push(ch);
        }
    }
    out
}
