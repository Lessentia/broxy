//! Validate the entire item before accepting even a partial token from either encoder.
mod frame;
mod lexicon;
use super::super::{Anchor, Genre, Hit, Kind, Observation};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provision {
    Definition,
    Procedure,
    Injury,
    Sanitary,
}

pub(in crate::domain::calibration) fn verified(text: &str, row: Observation, hits: &[Hit]) -> bool {
    if !matches!(row.ctx.genre, Genre::Medical | Genre::Public)
        || row.ctx.explicit_anchor
        || row.ctx.has_person_name
        || row.ctx.has_multi_word_name
        || row.ctx.anchor == Anchor::Quasi
        || row.ctx.refs != 0
        || row.ctx.evidence == 0
        || row.kinds[0] == row.kinds[1]
        || !row.kinds.contains(&Some(Kind::Patient))
        || !row.peaks.iter().all(|p| (0.0..=1.0).contains(p))
        || crate::domain::adjudicate::has_ru_identity_document(text)
    {
        return false;
    }
    let Some(body) = numbered(text) else {
        return false;
    };
    let Some(first) = hits.iter().find(|h| h.kind == Kind::Patient) else {
        return false;
    };
    let isolated = hits.len() == 1
        && row.ctx.anchor == Anchor::Absent
        && row.ctx.genre == Genre::Medical
        && punctuation(body.strip_suffix('.').unwrap_or(body))
        && super::pathology(body)
        && super::is_non_personal_patient_hit(first);
    (isolated || parse(body, row.ctx.anchor).is_some())
        && hits
            .iter()
            .filter(|h| h.kind == Kind::Patient)
            .all(|h| covered(body, h))
}

fn numbered(text: &str) -> Option<&str> {
    let (prefix, body) = text.trim_matches(' ').split_once(' ')?;
    let digits = prefix.strip_suffix(['.', ')'])?;
    let mut parts = digits.split('.');
    if (prefix.ends_with(')') && digits.contains('.'))
        || digits.matches('.').count() >= 4
        || !parts.all(|s| {
            (1..=3).contains(&s.len())
                && !s.starts_with('0')
                && s.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return None;
    }
    Some(body.trim_start_matches(' '))
}

fn parse(body: &str, anchor: Anchor) -> Option<Provision> {
    if body.len() > 2048 || body.contains(|c: char| c.is_whitespace() && c != ' ') {
        return None;
    }
    let sentence = body.strip_suffix(['.', ';']).unwrap_or(body);
    // Expand only a complete abbreviation, including the spaced form. Other
    // periods still delimit unverified sentences, dates or initials.
    let mut tokens = sentence.split_ascii_whitespace().peekable();
    let mut expanded = String::new();
    while let Some(token) = tokens.next() {
        if !expanded.is_empty() {
            expanded.push(' ');
        }
        if token == "т.е." || (token == "т." && tokens.next_if_eq(&"е.").is_some()) {
            expanded.push_str("то есть");
        } else {
            expanded.push_str(token);
        }
    }
    if !punctuation(&expanded) {
        return None;
    }
    let folded = expanded.to_lowercase().replace('ё', "е");
    if !anchor_explained(&folded, anchor) {
        return None;
    }
    let listing = folded.contains(';');
    let mut item = None;
    for clause in folded.split(';') {
        let words: Vec<_> = clause
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        if words.len() < 4 && !listing {
            return None;
        }
        let section = frame::classify(clause, &words)?;
        if (section != Provision::Injury && (listing || clause.contains(':')))
            || !valid_roles(&words, section)
        {
            return None;
        }
        item = Some(section);
    }
    item
}

// Only these soft anchors can be explained by the grammar below. Any new
// trigger requires an explicit interpretation before it can share this rule.
fn anchor_explained(body: &str, anchor: Anchor) -> bool {
    use lexicon::{adjective, noun};
    let mut words = body.split(|c: char| !c.is_alphabetic());
    match anchor {
        Anchor::Absent => true,
        Anchor::Quasi => false,
        Anchor::Confidential => words.any(|w| adjective(w, "закрыт внутренн")),
        Anchor::Individual => words.any(|w| {
            matches!(w, "пациента" | "госпитализации" | "позвонков")
                || noun(w, "позвонк позвоночник")
                || adjective(w, "межпозвоночн")
        }),
    }
}

fn punctuation(body: &str) -> bool {
    let mut depth = 0u8;
    let mut quoted = false;
    for (pos, ch) in body.char_indices() {
        match ch {
            'а'..='я' | 'ё' | ' ' | ',' | ':' | '-' | '–' | '—' | '0'..='9' => {}
            'А'..='Я' | 'Ё' if pos == 0 => {}
            '(' if depth == 0 => depth = 1,
            ')' if depth == 1 => depth = 0,
            '"' => quoted = !quoted,
            ';' if depth == 0 && !quoted => {}
            _ => return false,
        }
    }
    depth == 0 && !quoted
}

fn valid_roles(words: &[&str], provision: Provision) -> bool {
    use lexicon::{adjective, noun, trauma};
    let mut prev = None;
    for (index, &word) in words.iter().enumerate() {
        let next = words.get(index + 1).copied();
        let verified = match word {
            "пациента" => matches!(
                (provision, prev, next),
                (
                    Provision::Procedure,
                    Some("жизни"),
                    Some("реципиента") | None
                ) | (
                    Provision::Definition,
                    Some("смерть"),
                    Some("или" | "вследствие")
                )
            ),
            "его" => {
                matches!(next, Some("мозга" | "здоровья"))
                    || (provision == Provision::Definition
                        && next == Some("биологической")
                        && words.get(index + 2) == Some(&"смерти"))
            }
            "госпитализации" => prev == Some("требующая"),
            "больной" | "больная" => false,
            "для" => !matches!(prev, Some("только" | "не")),
            "у" => next == Some("плода"),
            w if adjective(w, "закрыт") => {
                next.is_some_and(trauma)
                    || matches!(words.get(..index), Some([.., head, open, "или"])
                    if trauma(head) && adjective(open, "открыт"))
            }
            w if adjective(w, "внутренн") => {
                next.is_some_and(|n| noun(n, "орган") || n == "органов")
            }
            w if noun(w, "позвонк") || w == "позвонков" => {
                prev.is_some_and(|p| adjective(p, "шейн грудн поясничн") || p == "нескольких")
            }
            _ => true,
        };
        let duration = provision == Provision::Sanitary
            && matches!(prev, Some("до" | "течение"))
            && matches!(next, Some("дня" | "дней" | "суток"))
            && !word.starts_with('0')
            && word.bytes().all(|b| b.is_ascii_digit())
            && word.parse::<u16>().is_ok_and(|n| n <= 365);
        if !verified || !(duration || lexicon::known(word, provision)) {
            return false;
        }
        prev = Some(word);
    }
    true
}

fn covered(body: &str, hit: &Hit) -> bool {
    let span = hit.substring.as_str();
    if span.trim() != span
        || !span
            .split(|c: char| !c.is_alphabetic())
            .any(|w| w.chars().count() >= 4)
        || !body.contains(span)
        || span.trim_end_matches(';').contains(';')
    {
        return false;
    }
    // Search from every character boundary, including overlapping occurrences.
    // The encoder can stop inside a word. Only its verified completion may follow.
    let body = body.to_lowercase().replace('ё', "е");
    let span = span.to_lowercase().replace('ё', "е");
    body.char_indices().all(|(pos, _)| {
        let (before, rest) = body.split_at(pos);
        let Some(after) = rest.strip_prefix(&span) else {
            return true;
        };
        (!span.starts_with(char::is_alphabetic) || !before.ends_with(char::is_alphabetic))
            && (!after.starts_with(char::is_alphabetic)
                || (span.chars().count() >= 6 && span.ends_with(char::is_alphabetic)))
    })
}
