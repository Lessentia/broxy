//! Empty form / null-value header detection (strictly fail-closed against filled names,
//! trailing tokens, alternative markup, arbitrary meta-values, or digits).

const FORM_LABELS: &[&str] = &[
    "фио", "ф.и.о.", "ф.и.о", "фамилия", "имя", "отчество", "фамилия, имя, отчество",
    "фамилия имя отчество", "место проживания", "место работы", "адрес", "адрес регистрации",
    "адрес доставки", "адрес проживания", "домашний адрес", "пациент", "заказчик", "сотрудник",
    "клиент", "получатель", "дата рождения", "паспорт", "снилс", "инн", "диагноз", "врач",
    "анамнез", "субъект", "контакт", "контактный телефон", "номер контактного телефона",
    "телефон", "почта", "номер карты", "табельный номер", "прописан", "жалобы на", "заключение",
    "анализы", "кабинет №", "личные данные", "фио заявителя", "фио сотрудника", "фио клиента",
    "подпись", "должность", "примечание", "комментарий", "индекс", "почтовый индекс", "статус",
    "дата", "номер", "организация", "подразделение",
];

const BARE_EMPTY_HEADERS: &[&str] = &[
    "фамилия", "фамилия, имя, отчество", "фамилия, имя, отчество полностью",
    "фамилия имя отчество", "фамилия и инициалы", "фамилия, инициалы", "ф.и.о", "фио",
    "номер контактного телефона", "контактный телефон", "адрес регистрации", "адрес доставки",
    "адрес проживания", "домашний адрес", "дата рождения", "место проживания", "место работы",
    "фио заявителя", "личные данные",
];

const SAFE_FORM_LABEL_HINTS: &[&str] = &[
    "при наличии", "полностью", "если имеется", "если есть", "при необходимости", "необязательно",
    "опционально", "заполняется при наличии",
];

const EXACT_NULL_VALUES: &[&str] = &[
    "не указано", "не указан", "не указана", "не указаны", "не заполнено", "не заполнен",
    "не заполнена", "не заполнены", "не заполняется", "отсутствует", "отсутствуют", "вакансия",
    "вакансия открыта", "не назначен", "не назначена", "не назначено", "не предъявлен",
    "не предъявлена", "не предъявлено", "не установлен", "не установлена", "не установлено",
    "без особенностей", "не определено", "не определен", "не определена", "не передаются",
    "самовывоз", "не присвоен", "не присвоена", "не присвоено", "нет данных", "без патологии",
    "в пределах нормы", "уточняется", "оставить пустым", "не требуется", "нет", "н/д", "прочерк",
];

const EMPTY_HEADER_COLON_PREFIXES: &[&str] = &[
    "форма заявления", "поле анкеты", "раздел бланка", "шаблон карточки", "заголовок таблицы",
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

fn strip_single_footnote_star(s: &str) -> Option<String> {
    let Some(pos) = s.find('*') else {
        return Some(s.to_owned());
    };
    let (Some(left), Some(right)) = (s.get(..pos), s.get(pos + 1..)) else {
        return None;
    };
    if right.contains('*') {
        return None;
    }
    let left_ok = left
        .chars()
        .next_back()
        .is_some_and(|c| ('а'..='я').contains(&c));
    let right_ok = right
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || c == ')');
    (left_ok && right_ok).then(|| format!("{left}{right}"))
}

fn is_bare_empty_header(orig_trimmed: &str) -> bool {
    if orig_trimmed.is_empty()
        || orig_trimmed.len() > 96
        || orig_trimmed.contains([':', ';', '|', '[', ']', '/', '\n', '\r'])
        || orig_trimmed.chars().any(char::is_numeric)
    {
        return false;
    }
    let norm = normalize_spaces_ru(orig_trimmed);
    let Some(clean) = strip_single_footnote_star(&norm) else {
        return false;
    };
    let unwrapped = strip_balanced_outer_parens(&clean);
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

fn is_known_form_field(part: &str) -> bool {
    let norm = normalize_spaces_ru(part);
    let p = norm.strip_suffix('.').unwrap_or(&norm).trim();
    FORM_LABELS.contains(&p) || BARE_EMPTY_HEADERS.contains(&p)
}

/// Strictly parses a closed column/field list separated by `,`, `;` (when allowed), or lowercase
/// conjunction `" и "`. Rejects empty items, trailing delimiters, digits, values, or unknown tokens.
fn is_form_field_spec(raw_val: &str, allow_semicolon: bool) -> bool {
    let trimmed = raw_val.trim();
    if trimmed.is_empty()
        || (!allow_semicolon && trimmed.contains(';'))
        || trimmed.contains([':', '|', '[', ']', '*', '/', '\n', '\r'])
        || trimmed.chars().any(char::is_numeric)
    {
        return false;
    }
    if is_bare_empty_header(trimmed) {
        return true;
    }
    let sep = |c: char| c == ',' || (allow_semicolon && c == ';');
    let mut count = 0usize;
    for chunk in trimmed.split(sep) {
        let chunk_t = chunk.trim();
        if chunk_t.is_empty() {
            return false;
        }
        if is_known_form_field(chunk_t) {
            count += 1;
            continue;
        }
        for piece in chunk_t.split(" и ") {
            let p = piece.trim();
            if p.is_empty() || !is_known_form_field(p) {
                return false;
            }
            count += 1;
        }
    }
    (2..=6).contains(&count)
}

/// Returns `true` ONLY when `text` is a strictly verified meta-header whose entire value is a
/// closed-vocabulary list of form/table column names (zero values, trailing words, or names).
#[must_use]
pub(crate) fn is_verified_form_column_header(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.contains(['\n', '\r', '|', '[', ']', '*'])
        || trimmed.chars().any(char::is_numeric)
    {
        return false;
    }
    let Some((raw_label, raw_val)) = trimmed.split_once(':') else {
        return false;
    };
    if raw_label.contains(';') || raw_val.contains(':') {
        return false;
    }
    let norm_label = normalize_spaces_ru(raw_label);
    let Some(label) = strip_safe_trailing_hint(&norm_label) else {
        return false;
    };
    let is_meta = EMPTY_HEADER_COLON_PREFIXES.contains(&label) || is_quoted_form_label(label);
    is_meta && is_form_field_spec(raw_val, label == "заголовок таблицы")
}

/// Returns `true` ONLY for an exact empty form header or null-value template field
/// (`ФИО: не указано`, `Номер контактного телефона`, `Заголовок таблицы: Клиент; Адрес; Статус`)
/// with zero filled personal data, trailing tokens, digits, or unvetted markup.
#[must_use]
pub fn is_empty_form_or_null_header(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.contains(['\n', '\r', '|', '[', ']'])
        || trimmed.chars().any(char::is_numeric)
    {
        return false;
    }
    if is_bare_empty_header(trimmed) {
        return true;
    }
    if trimmed.contains('*') {
        return false;
    }
    let Some((raw_label, raw_val)) = trimmed.split_once(':') else {
        return false;
    };
    if raw_label.contains(';') || raw_val.contains(':') {
        return false;
    }
    let norm_label = normalize_spaces_ru(raw_label);
    let Some(label) = strip_safe_trailing_hint(&norm_label) else {
        return false;
    };
    if FORM_LABELS.contains(&label) {
        return !raw_val.contains(';') && is_placeholder_value(raw_val);
    }
    let is_meta_header = EMPTY_HEADER_COLON_PREFIXES.contains(&label) || is_quoted_form_label(label);
    let allow_semi = label == "заголовок таблицы";
    is_meta_header
        && ((!raw_val.contains(';') && is_placeholder_value(raw_val))
            || is_form_field_spec(raw_val, allow_semi))
}
