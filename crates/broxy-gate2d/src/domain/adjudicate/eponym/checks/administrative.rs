use super::fold_ru;

const ADMIN_UNIT_NOUNS: &[&str] = &[
    "край",
    "края",
    "крае",
    "краю",
    "краем",
    "улус",
    "улуса",
    "улусу",
    "улусом",
    "улусе",
    "кожуун",
    "кожууна",
    "кожууну",
    "кожууном",
    "кожууне",
    "аймак",
    "аймака",
    "аймаку",
    "аймаком",
    "аймаке",
    "наслег",
    "наслега",
    "наслегу",
    "наслегом",
    "наслеге",
    "сумон",
    "сумона",
    "сумону",
    "сумоном",
    "сумоне",
    "арбан",
    "арбана",
    "арбану",
    "арбаном",
    "арбане",
    "сомон",
    "сомона",
    "сомону",
    "сомоном",
    "сомоне",
    "район",
    "района",
    "району",
    "районом",
    "районе",
    "округ",
    "округа",
    "округу",
    "округом",
    "округе",
    "область",
    "области",
    "областью",
    "республика",
    "республики",
    "республике",
    "республику",
    "республикой",
    "аул",
    "аула",
    "аулу",
    "аулом",
    "ауле",
    "станица",
    "станицы",
    "станице",
    "станицу",
    "станицей",
];

const ADJ_TOPONYM_ENDINGS: &[&str] = &[
    "ский",
    "ская",
    "ское",
    "ские",
    "ского",
    "ской",
    "скому",
    "ским",
    "ском",
    "ских",
    "скую",
    "цкий",
    "цкая",
    "цкое",
    "цкие",
    "цкого",
    "цкой",
    "цкому",
    "цким",
    "цком",
    "цких",
    "цкую",
];

/// Returns `true` when `low` is an exact inflected Russian or republic administrative unit noun.
pub(crate) fn is_admin_unit_noun(low: &str) -> bool {
    ADMIN_UNIT_NOUNS.contains(&low)
}

/// Returns `true` for a capitalized adjectival toponym (`Намский`, `Дзун-Хемчикского`) modifying
/// an immediately following administrative unit noun (`улус`, `кожуун`, `аймак`, `район`, etc.).
pub(crate) fn is_admin_toponym_modifier(word: &str, next_word: Option<&str>) -> bool {
    let Some(next) = next_word else {
        return false;
    };
    if !word.starts_with(char::is_uppercase) {
        return false;
    }
    let next_low = fold_ru(next.trim_end_matches('.'));
    if !is_admin_unit_noun(&next_low) {
        return false;
    }
    let low = fold_ru(word);
    let last_part = low.rsplit(['-', '‑', '–']).next().unwrap_or(&low);
    ADJ_TOPONYM_ENDINGS.iter().any(|e| last_part.ends_with(e))
}
