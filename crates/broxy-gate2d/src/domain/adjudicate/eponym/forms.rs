//! Empty form / null-value header detection (strictly fail-closed against filled names or digits).

const FORM_LABELS: &[&str] = &[
    "фио",
    "ф.и.о.",
    "ф.и.о",
    "место проживания",
    "место работы",
    "адрес",
    "адрес регистрации",
    "адрес доставки",
    "адрес проживания",
    "домашний адрес",
    "пациент",
    "заказчик",
    "сотрудник",
    "клиент",
    "получатель",
    "дата рождения",
    "паспорт",
    "снилс",
    "диагноз",
    "врач",
    "анамнез",
    "субъект",
    "контакт",
    "контактный телефон",
    "телефон",
    "почта",
    "номер карты",
    "табельный номер",
    "прописан",
    "жалобы на",
    "заключение",
    "анализы",
    "кабинет №",
    "личные данные",
    "фио заявителя",
];

const NULL_VALUE_PREFIXES: &[&str] = &[
    "не указан",
    "не заполнен",
    "отсутству",
    "ваканси",
    "не назначен",
    "не предъявлен",
    "не установлен",
    "без особенностей",
    "не определен",
    "не передаются",
    "самовывоз",
    "не присвоен",
    "нет данных",
    "без патологии",
    "в пределах нормы",
    "уточняется",
    "оставить пустым",
    "не требуется",
];

const EMPTY_HEADER_COLON_PREFIXES: &[&str] = &[
    "форма заявления",
    "поле анкеты",
    "раздел бланка",
    "шаблон карточки",
    "заголовок таблицы",
    "образец заполнения",
];

fn has_two_consecutive_digits(text: &str) -> bool {
    let mut prev_digit = false;
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            if prev_digit {
                return true;
            }
            prev_digit = true;
        } else {
            prev_digit = false;
        }
    }
    false
}

fn strip_trailing_parens(label: &str) -> &str {
    let t = label.trim();
    if let Some(open) = t.rfind('(')
        && t.ends_with(')')
    {
        return t.get(..open).map_or(t, str::trim);
    }
    t
}

fn is_placeholder_value(val: &str) -> bool {
    let v = val.trim().trim_end_matches('.').trim();
    if v.is_empty() {
        return false;
    }
    if v.chars().all(|c| matches!(c, '_' | '—' | '-' | '–')) {
        return true;
    }
    let low = v.to_lowercase().replace('ё', "е");
    NULL_VALUE_PREFIXES.iter().any(|p| low.starts_with(p))
}

fn is_bare_empty_header(low: &str) -> bool {
    let stripped = low
        .trim_start_matches('(')
        .trim_end_matches([')', '.'])
        .trim();
    if stripped.len() > 64 || stripped.contains(':') || stripped.chars().any(char::is_numeric) {
        return false;
    }
    stripped.starts_with("фамилия")
        || stripped.starts_with("номер контактного телефона")
        || stripped.starts_with("ф.и.о")
}

/// Returns `true` for an empty form header or null-value template field (`ФИО: не указано`,
/// `Номер контактного телефона`, `Поле анкеты: ...`) containing no digits or filled names.
#[must_use]
pub fn is_empty_form_or_null_header(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) || has_two_consecutive_digits(trimmed) {
        return false;
    }
    let low = trimmed.to_lowercase().replace('ё', "е");
    if is_bare_empty_header(&low) {
        return true;
    }
    let Some((raw_label, raw_val)) = low.split_once(':') else {
        return false;
    };
    let label = strip_trailing_parens(raw_label);
    if FORM_LABELS.contains(&label) && is_placeholder_value(raw_val) {
        return true;
    }
    let is_meta_header = EMPTY_HEADER_COLON_PREFIXES.contains(&label)
        || ((label.starts_with("поле «") || label.starts_with("графа «")) && label.ends_with('»'));
    let val = raw_val.trim().trim_end_matches('.').trim();
    if is_meta_header && (3..=120).contains(&val.len()) && !val.chars().any(char::is_numeric) {
        return !text.split(|c: char| !c.is_alphabetic()).any(|w| {
            let wl = w.to_lowercase().replace('ё', "е");
            !w.is_empty()
                && w.starts_with(char::is_uppercase)
                && super::super::lexicon::is_init_surname_or_name(&wl)
        });
    }
    false
}
