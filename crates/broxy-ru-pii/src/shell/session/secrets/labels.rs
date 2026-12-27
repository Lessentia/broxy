use super::{
    Label,
    fold::{StackBuf, is_label_separator},
};

const MAX_LABEL_BYTES: usize = 48;

enum LabelCheck {
    Matched(Label),
    NoMatch,
    ImpossiblePrefix,
}

fn normalize_label_key<'a>(raw: &str, out: &'a mut StackBuf<MAX_LABEL_BYTES>) -> Option<&'a str> {
    for ch in raw.chars() {
        if is_label_separator(ch) {
            continue;
        }
        if ch.is_ascii() {
            let low = ch.to_ascii_lowercase();
            if !matches!(low, 'a'..='z' | '2') {
                return None;
            }
            out.push_char(low)?;
        } else if matches!(ch, 'а'..='я') {
            out.push_char(ch)?;
        } else {
            for lower in ch.to_lowercase() {
                let mapped = if lower == 'ё' { 'е' } else { lower };
                if !matches!(mapped, 'а'..='я' | 'a'..='z' | '2') {
                    return None;
                }
                out.push_char(mapped)?;
            }
        }
    }
    out.as_str()
}

fn label_check(raw: &str) -> LabelCheck {
    if raw.len() > 96 {
        return LabelCheck::ImpossiblePrefix;
    }
    if raw.is_empty() {
        return LabelCheck::NoMatch;
    }
    let mut key = StackBuf::<MAX_LABEL_BYTES>::new();
    let Some(name) = normalize_label_key(raw, &mut key) else {
        return LabelCheck::ImpossiblePrefix;
    };
    match match_label_name(name) {
        Some(kind) => LabelCheck::Matched(kind),
        None => LabelCheck::NoMatch,
    }
}

pub(super) fn label(raw: &str) -> Option<Label> {
    match label_check(raw) {
        LabelCheck::Matched(kind) => Some(kind),
        LabelCheck::NoMatch | LabelCheck::ImpossiblePrefix => None,
    }
}

fn match_label_name(name: &str) -> Option<Label> {
    match name {
        "cvv"
        | "cvc"
        | "cvv2"
        | "cvc2"
        | "cvvcvc"
        | "cvccvv"
        | "cvv2cvc2"
        | "cvc2cvv2"
        | "кодcvv"
        | "кодcvc"
        | "cvcкодкарты"
        | "cvvкодкарты"
        | "картойкодбезопасности"
        | "оплатыкодбезопасности"
        | "картакодбезопасности"
        | "cvvкод"
        | "cvcкод"
        | "cvvкарты"
        | "cvcкарты"
        | "cvv2карты"
        | "cvc2карты"
        | "кодбезопасностикарты"
        | "кодпроверкикарты"
        | "коднаоборотекарты"
        | "кодсобратнойстороныкарты"
        | "cardsecuritycode"
        | "cardcvv"
        | "cardcvc" => Some(Label::Verification),
        "pin"
        | "pincode"
        | "пин"
        | "пинкод"
        | "pinкод"
        | "pinкарты"
        | "cardpin"
        | "пинкарты"
        | "пинкодкарты"
        | "pinкодкарты" => Some(Label::CardDigits4To6),
        "token"
        | "accesstoken"
        | "refreshtoken"
        | "authtoken"
        | "apitoken"
        | "bearertoken"
        | "bottoken"
        | "apikey"
        | "xapikey"
        | "bearer"
        | "secret"
        | "secretkey"
        | "clientsecret"
        | "apisecret"
        | "ключ"
        | "ключapi"
        | "apiключ"
        | "секрет"
        | "секретныйключ"
        | "ключдоступа"
        | "токен"
        | "токендоступа"
        | "токенавторизации"
        | "токенapi"
        | "apiтокен"
        | "токенсессии"
        | "токенинтеграции"
        | "ключинтеграции"
        | "коддоступа"
        | "кодавторизации"
        | "кодподтверждения"
        | "кодактивации"
        | "кодинтеграции"
        | "кодверификации"
        | "секретныйкод" => Some(Label::Credential),
        "authorization" | "авторизация" | "auth" | "key" | "авторизации" => {
            Some(Label::Authentication)
        }
        _ => None,
    }
}

pub(super) fn context(prefix: &str) -> Option<Label> {
    let window = prefix.get(prefix.ceil_char_boundary(prefix.len().saturating_sub(128))..)?;
    let trim = |c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '«' | '»' | '\x60' | '—' | '–' | '№')
    };
    let head = window.trim_end_matches(trim);
    let before = match head.strip_suffix(['=', ':']) {
        Some(s) => s.trim_end_matches(trim),
        None => head,
    };
    if before.len() == window.len() || before.ends_with(['=', ':', '.']) {
        return None;
    }
    let before = before.rsplit([',', ';', '{', '(', '[']).next()?;
    let mut start = before.len();
    let mut found = None;
    for word in before.split_whitespace().rev().take(5) {
        let clean = word.trim_start_matches(['[', '(', '{', '\'', '"', '«', '\x60']);
        start = before
            .get(..start)?
            .trim_end()
            .len()
            .checked_sub(clean.len())?;
        match label_check(before.get(start..)?) {
            LabelCheck::Matched(kind) => found = Some(kind),
            LabelCheck::NoMatch => {}
            LabelCheck::ImpossiblePrefix => break,
        }
        if clean.len() != word.len() {
            break;
        }
    }
    found
}
