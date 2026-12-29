use super::{
    PublicPlaceSpan, REPUBLIC_ABBREVS, fold_ru, is_non_name_sentence_starter, is_non_person_cap,
    tokenize_words,
};

fn is_singular_past_verb(word: &str) -> bool {
    if word.chars().count() < 4 || !word.chars().all(|c| ('а'..='я').contains(&c) || c == 'ё') {
        return false;
    }
    let low = fold_ru(word);
    if matches!(
        low.as_str(),
        "зала"
            | "отдела"
            | "вокзала"
            | "филиала"
            | "квартала"
            | "канала"
            | "портала"
            | "терминала"
            | "журнала"
            | "сигнала"
            | "материала"
            | "интервала"
            | "персонала"
            | "раздела"
            | "пробела"
            | "предела"
            | "тела"
            | "дела"
            | "села"
            | "узла"
            | "числа"
            | "крыла"
            | "русла"
            | "масла"
            | "кресла"
            | "зеркала"
            | "правила"
            | "начала"
    ) {
        return false;
    }
    [
        "ал", "ала", "ел", "ела", "ил", "ила", "ял", "яла", "ул", "ула", "ыл", "ыла", "шла", "шел",
    ]
    .iter()
    .any(|suf| low.ends_with(suf))
}

/// Symmetrically inspects non-place clauses on both sides of real `places` byte ranges
/// (never searching for literal placeholder text) for an unvetted capitalized subject paired
/// with a singular active past verb (`Дзуццати пришёл.`), while allowing ordinary
/// infrastructure/state clauses (`Остановка открыта.`).
pub(crate) fn has_adjacent_clause_person_subject(text: &str, places: &[PublicPlaceSpan]) -> bool {
    super::super::boundaries(text)
        .as_chunks::<2>()
        .0
        .iter()
        .any(|&[a, b]| {
            if places.iter().any(|p| p.range.start < b && a < p.range.end) {
                return false;
            }
            let Some(clause) = text.get(a..b) else {
                return false;
            };
            let toks = tokenize_words(clause);
            let (Some(t0), Some(t1)) = (toks.first(), toks.get(1)) else {
                return false;
            };
            let w0 = t0.raw(clause).trim_end_matches('.');
            let w1 = t1.raw(clause).trim_end_matches('.');
            w0.chars().count() >= 2
                && w0.starts_with(char::is_uppercase)
                && !is_non_name_sentence_starter(w0)
                && !is_non_person_cap(w0)
                && !REPUBLIC_ABBREVS.contains(&w0)
                && is_singular_past_verb(w1)
        })
}
