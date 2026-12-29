pub(super) mod reference;

use super::Hit;

/// Admits ONLY a single verified clinical pathology lexeme or closed 2-word anatomical form
/// (`Фибрилляция предсердий`) with zero digits, punctuation, or open trailing words.
pub(super) fn is_non_personal_patient_hit(hit: &Hit) -> bool {
    let trimmed = hit.substring.trim().trim_end_matches('.');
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
