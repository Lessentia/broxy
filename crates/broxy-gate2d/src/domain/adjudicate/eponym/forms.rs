//! Empty form / null-value header detection (strictly fail-closed against filled names,
//! trailing tokens, alternative markup, arbitrary meta-values, or digits).

const FORM_LABELS: &[&str] = &[
    "фио",
    "ф.и.о.",
    "ф.и.о",
    "фамилия",
    "имя",
    "отчество",
    "фамилия, имя, отчество",
    "фамилия имя отчество",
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
    "инн",
    "диагноз",
    "врач",
    "анамнез",
    "субъект",
    "контакт",
    "контактный телефон",
    "номер контактного телефона",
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
    "подпись",
    "должность",
    "примечание",
    "комментарий",
];

const BARE_EMPTY_HEADERS: &[&str] = &[
    "фамилия",
    "фамилия, имя, отчество",
    "фамилия имя отчество",
    "фамилия и инициалы",
    "фамилия, инициалы",
    "ф.и.о",
    "фио",
    "номер контактного телефона",
    "контактный телефон",
    "адрес регистрации",
    "адрес доставки",
    "адрес проживания",
    "домашний адрес",
    "дата рождения",
    "место проживания",
    "место работы",
    "фио заявителя",
    "личные данные",
];

const SAFE_FORM_LABEL_HINTS: &[&str] = &[
    "при наличии",
    "полностью",
    "если имеется",
    "если есть",
    "при необходимости",
    "необязательно",
    "опционально",
    "заполняется при наличии",
];

const EXACT_NULL_VALUES: &[&str] = &[
    "не указано",
    "не указан",
    "не указана",
    "не указаны",
    "не заполнено",
    "не заполнен",
    "не заполнена",
    "не заполнены",
    "не заполняется",
    "отсутствует",
    "отсутствуют",
    "вакансия",
    "вакансия открыта",
    "не назначен",
    "не назначена",
    "не назначено",
    "не предъявлен",
    "не предъявлена",
    "не предъявлено",
    "не установлен",
    "не установлена",
    "не установлено",
    "без особенностей",
    "не определено",
    "не определен",
    "не определена",
    "не передаются",
    "самовывоз",
    "не присвоен",
    "не присвоена",
    "не присвоено",
    "нет данных",
    "без патологии",
    "в пределах нормы",
    "уточняется",
    "оставить пустым",
    "не требуется",
    "нет",
    "н/д",
    "прочерк",
];

const EMPTY_HEADER_COLON_PREFIXES: &[&str] = &[
    "форма заявления",
    "поле анкеты",
    "раздел бланка",
    "шаблон карточки",
    "заголовок таблицы",
    "образец заполнения",
];

fn normalize_spaces_ru(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = false;
    for ch in text.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
            continue;
        }
        prev_ws = false;
        for lower in ch.to_lowercase() {
            out.push(if lower == 'ё' { 'е' } else { lower });
        }
    }
    out
}

fn strip_balanced_outer_parens(text: &str) -> &str {
    if let Some(inner) = text.strip_prefix('(').and_then(|s| s.strip_suffix(')'))
        && !inner.contains(['(', ')'])
    {
        return inner.trim();
    }
    text
}

/// Validates and strips at most one trailing parenthetical template hint from `label`.
/// Returns `None` if `label` contains any unvetted parenthetical text (e.g. `ФИО (Иванов)`).
fn strip_safe_trailing_hint(label: &str) -> Option<&str> {
    if !label.contains(['(', ')']) {
        return Some(label);
    }
    let open = label.find('(')?;
    let close = label.rfind(')')?;
    if close + 1 != label.len() {
        return None;
    }
    let head = label.get(..open)?.trim();
    let inner = label.get(open + 1..close)?.trim();
    if head.contains(['(', ')']) || inner.contains(['(', ')']) {
        return None;
    }
    SAFE_FORM_LABEL_HINTS.contains(&inner).then_some(head)
}

fn is_placeholder_value(raw_val: &str) -> bool {
    let v = raw_val.trim();
    let v = v.strip_suffix('.').unwrap_or(v).trim();
    if v.is_empty() || v.chars().any(char::is_numeric) {
        return false;
    }
    let has_blank_mark = v.chars().any(|c| matches!(c, '_' | '—' | '-' | '–'));
    if has_blank_mark
        && v.chars()
            .all(|c| matches!(c, '_' | '—' | '-' | '–' | ' ' | '\t' | '\u{a0}'))
    {
        return true;
    }
    let norm = normalize_spaces_ru(v);
    EXACT_NULL_VALUES.contains(&norm.as_str())
}

fn is_bare_empty_header(orig_trimmed: &str) -> bool {
    if orig_trimmed.is_empty()
        || orig_trimmed.len() > 96
        || orig_trimmed.contains([':', ';', '|', '[', ']', '*', '/', '\n', '\r'])
        || orig_trimmed.chars().any(char::is_numeric)
    {
        return false;
    }
    let norm = normalize_spaces_ru(orig_trimmed);
    let unwrapped = strip_balanced_outer_parens(&norm);
    let no_dot = unwrapped.strip_suffix('.').unwrap_or(unwrapped).trim();
    let Some(base) = strip_safe_trailing_hint(no_dot) else {
        return false;
    };
    BARE_EMPTY_HEADERS.contains(&base)
}

fn is_quoted_form_label(label: &str) -> bool {
    let Some(inner) = label
        .strip_prefix("поле «")
        .or_else(|| label.strip_prefix("графа «"))
        .and_then(|s| s.strip_suffix('»'))
    else {
        return false;
    };
    let clean = inner.trim().strip_suffix('.').unwrap_or(inner.trim()).trim();
    let Some(base) = strip_safe_trailing_hint(clean) else {
        return false;
    };
    FORM_LABELS.contains(&base) || BARE_EMPTY_HEADERS.contains(&base)
}

fn is_form_field_spec(raw_val: &str) -> bool {
    let trimmed = raw_val.trim();
    if trimmed.is_empty()
        || trimmed.contains([':', ';', '|', '[', ']', '*', '/', '\n', '\r'])
        || trimmed.chars().any(char::is_numeric)
    {
        return false;
    }
    if is_bare_empty_header(trimmed) {
        return true;
    }
    let parts: Vec<&str> = trimmed.split(',').collect();
    (2..=5).contains(&parts.len())
        && parts.iter().all(|part| {
            let norm = normalize_spaces_ru(part);
            let p = norm.strip_suffix('.').unwrap_or(&norm).trim();
            FORM_LABELS.contains(&p) || BARE_EMPTY_HEADERS.contains(&p)
        })
}

/// Returns `true` ONLY for an exact empty form header or null-value template field
/// (`ФИО: не указано`, `Номер контактного телефона`, `Поле анкеты: фамилия, имя, отчество`)
/// with zero filled personal data, trailing tokens, digits, or unvetted markup.
#[must_use]
pub fn is_empty_form_or_null_header(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.contains(['\n', '\r', ';', '|', '[', ']', '*'])
        || trimmed.chars().any(char::is_numeric)
    {
        return false;
    }
    if is_bare_empty_header(trimmed) {
        return true;
    }
    let Some((raw_label, raw_val)) = trimmed.split_once(':') else {
        return false;
    };
    if raw_val.contains(':') {
        return false;
    }
    let norm_label = normalize_spaces_ru(raw_label);
    let Some(label) = strip_safe_trailing_hint(&norm_label) else {
        return false;
    };
    if FORM_LABELS.contains(&label) {
        return is_placeholder_value(raw_val);
    }
    let is_meta_header = EMPTY_HEADER_COLON_PREFIXES.contains(&label) || is_quoted_form_label(label);
    is_meta_header && (is_placeholder_value(raw_val) || is_form_field_spec(raw_val))
}
