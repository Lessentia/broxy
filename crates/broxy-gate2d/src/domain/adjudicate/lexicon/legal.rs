//! Non-person Russian contract, procurement, legal document, and medical catalog class nouns
//! and institutional adjectives (strictly excluding `-ов`/`-ев`/`-ин` surname-colliding endings).

const MASC_HARD_STEMS: &[&str] = &[
    "контракт",
    "поставщик",
    "подрядчик",
    "субподрядчик",
    "заказчик",
    "плательщик",
    "товар",
    "раздел",
    "реестр",
    "протокол",
];

const MASC_SOFT_ROLE_STEMS: &[&str] = &[
    "исполнител",
    "получател",
    "грузополучател",
    "грузоотправител",
    "отправител",
];

const FEM_A_STEMS: &[&str] = &["сторон", "заявк", "доставк", "упаковк"];

const NEUT_O_STEMS: &[&str] = &["мест"];

const DOC_IO_STEMS: &[&str] = &["приложени", "спецификаци"];

const LEGAL_ADJ_STEMS: &[&str] = &[
    "государственн",
    "бюджетн",
    "техническ",
    "упаковочн",
    "отгрузочн",
    "сводн",
    "транспортн",
    "гарантийн",
    "функциональн",
    "накладн",
];

const EXACT_LEGAL_WORDS: &[&str] = &[
    "заявок",
    "план",
    "плана",
    "плану",
    "планом",
    "плане",
    "планы",
    "спецификаций",
    "приложений",
    "данные",
    "данных",
    "данным",
    "данными",
];

/// Unambiguous plural WHO ATC pharmacological class headers (never personal names or surnames).
const MEDICAL_CATALOG_NOUNS: &[&str] = &[
    "инсулины",
    "растворы",
    "антиагреганты",
    "ингибиторы",
    "гормоны",
];

// Intentionally omits `"ов"` to avoid collisions with Russian surnames (`Поставщиков`, `Контрактов`).
const MASC_HARD_ENDINGS: &[&str] = &["", "а", "у", "ом", "е", "ы", "и", "ам", "ами", "ах"];

const MASC_SOFT_ENDINGS: &[&str] = &["ь", "я", "ю", "ем", "е", "и", "ей", "ям", "ями", "ях"];

const FEM_A_ENDINGS: &[&str] = &["", "а", "ы", "и", "е", "у", "ой", "ою", "ам", "ами", "ах"];

const NEUT_O_ENDINGS: &[&str] = &["", "о", "а", "у", "ом", "е", "ам", "ами", "ах"];

const DOC_IO_ENDINGS: &[&str] = &["е", "я", "и", "ю", "ем", "ей", "й", "ям", "ями", "ях"];

const ADJ_ENDINGS: &[&str] = &[
    "ий", "ый", "ой", "ая", "яя", "ое", "ее", "ого", "его", "ому", "ему", "ым", "им", "ом", "ем",
    "ую", "юю", "ые", "ие", "ых", "их", "ыми", "ими",
];

fn matches_stem_table(low: &str, stems: &[&str], endings: &[&str]) -> bool {
    stems.iter().any(|stem| {
        low.strip_prefix(stem)
            .is_some_and(|rest| endings.contains(&rest))
    })
}

/// Normative federal procurement / public-law phrases (44-ФЗ, 149-ФЗ) whose generic terms
/// (`закрытый аукцион`, `государственную тайну`) are statutory law, not private secrets.
const STATUTORY_PUBLIC_LAW_PHRASES: &[&str] = &[
    "закрытый аукцион",
    "закрытых электрон",
    "закрытые конкурент",
    "закрытого аукцион",
    "государственную тайн",
    "служебную тайн",
    "коммерческую тайн",
    "общедоступной информац",
    "закупках товаров",
    "настоящей стать",
    "электронная площадка",
];

/// Returns `true` when folded legal text refers to statutory public-law definitions.
pub(crate) fn is_statutory_public_law_conf(folded: &str) -> bool {
    STATUTORY_PUBLIC_LAW_PHRASES
        .iter()
        .any(|k| folded.contains(k))
}

/// Returns `true` for generic Russian contract, procurement, legal document, and medical catalog
/// class nouns/adjectives that never denote a personal name.
pub(super) fn is_legal_non_person(low: &str) -> bool {
    EXACT_LEGAL_WORDS.contains(&low)
        || MEDICAL_CATALOG_NOUNS.contains(&low)
        || matches_stem_table(low, MASC_HARD_STEMS, MASC_HARD_ENDINGS)
        || matches_stem_table(low, MASC_SOFT_ROLE_STEMS, MASC_SOFT_ENDINGS)
        || matches_stem_table(low, FEM_A_STEMS, FEM_A_ENDINGS)
        || matches_stem_table(low, NEUT_O_STEMS, NEUT_O_ENDINGS)
        || matches_stem_table(low, DOC_IO_STEMS, DOC_IO_ENDINGS)
        || matches_stem_table(low, LEGAL_ADJ_STEMS, ADJ_ENDINGS)
}
