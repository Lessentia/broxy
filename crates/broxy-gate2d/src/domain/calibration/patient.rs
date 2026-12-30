pub(super) mod reference;

use super::{Hit, Kind, Observation};

/// Extra vetoes only. Non-patient hits still need the ordinary public-text check.
pub(super) fn conflicting_hits(text: &str, row: Observation, hits: &[Hit]) -> bool {
    if !row.kinds.contains(&Some(Kind::Patient)) && !hits.iter().any(|h| h.kind == Kind::Patient) {
        return false;
    }
    // A bare identity, a competing label on the patient expression or an
    // unsupported model vote must not inherit the lowercase public-text rule.
    row.kinds
        .iter()
        .flatten()
        .any(|k| !hits.iter().any(|h| h.kind == *k))
        || hits.iter().any(|hit| match hit.kind {
            Kind::Patient => false,
            Kind::CommercialSecret | Kind::Address => true,
            Kind::Employee | Kind::Person => {
                !text.contains(&hit.substring)
                    || hit.substring.split_whitespace().nth(1).is_none()
                    || hits.iter().any(|p| {
                        p.kind == Kind::Patient
                            && (p.substring.contains(&hit.substring)
                                || hit.substring.contains(&p.substring))
                    })
            }
        })
}

/// Admits ONLY a single verified clinical pathology lexeme or closed 2-word anatomical form
/// (`Фибрилляция предсердий`) with zero digits, punctuation, or open trailing words.
pub(super) fn is_non_personal_patient_hit(hit: &Hit) -> bool {
    pathology(&hit.substring)
}

fn pathology(expression: &str) -> bool {
    let trimmed = expression.trim().trim_end_matches('.');
    let alpha_ws =
        |c: char| c.is_alphabetic() || matches!(c, ' ' | '\t' | '\u{a0}' | '-' | '‑' | '–');
    if trimmed.is_empty() || !trimmed.chars().all(alpha_ws) {
        return false;
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if let [head] = words.as_slice() {
        matches!(
            head.to_lowercase().replace('ё', "е").as_str(),
            "фибрилляция"
                | "фибрилляции"
                | "аритмия"
                | "аритмии"
                | "гипертензия"
                | "гипертензии"
                | "тахикардия"
                | "тахикардии"
                | "брадикардия"
                | "брадикардии"
                | "пневмония"
                | "пневмонии"
                | "ишемия"
                | "ишемии"
                | "анемия"
                | "анемии"
                | "тромбоэмболия"
                | "тромбоэмболии"
        )
    } else if let [head, qual] = words.as_slice() {
        let pair = (
            head.to_lowercase().replace('ё', "е"),
            qual.to_lowercase().replace('ё', "е"),
        );
        !qual.starts_with(char::is_uppercase)
            && matches!(
                (pair.0.as_str(), pair.1.as_str()),
                ("фибрилляция" | "фибрилляции", "предсердий")
                    | ("аритмия" | "аритмии", "сердца")
                    | (
                        "гипертензия" | "гипертензии",
                        "артериальная" | "артериальной"
                    )
                    | ("ишемия" | "ишемии", "миокарда")
                    | ("тромбоэмболия" | "тромбоэмболии", "легочной")
            )
    } else {
        false
    }
}
