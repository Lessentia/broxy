//! Validate the entire item before accepting even a partial token from either encoder.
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
        || row.ctx.anchor == Anchor::Quasi
        || row.ctx.refs != 0
        || row.ctx.has_multi_word_name
        || row.kinds[0] == row.kinds[1]
        || !row.kinds.contains(&Some(Kind::Patient))
        || !row
            .kinds
            .iter()
            .flatten()
            .all(|k| hits.iter().any(|h| h.kind == *k))
        || !row.peaks.iter().all(|p| (0.0..=1.0).contains(p))
    {
        return false;
    }
    let Some(body) = numbered(text) else {
        return false;
    };
    let Some(provision) = parse(body) else {
        return false;
    };
    hits.iter().all(|hit| covered(body, provision, hit))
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

fn parse(body: &str) -> Option<Provision> {
    if body.len() > 2048 {
        return None;
    }
    let sentence = body.strip_suffix(['.', ';']).unwrap_or(body);
    let expanded = sentence.replace(" т.е. ", " ");
    if !punctuation(&expanded) {
        return None;
    }
    let folded = expanded.to_lowercase().replace('ё', "е");
    let mut item = None;
    for clause in folded.split(';') {
        let words: Vec<_> = clause
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        if words.len() < 4 && !folded.contains(';') {
            return None;
        }
        let section = clinical_clause(&words)?;
        // A list may continue with another anatomical criterion, never a new topic.
        if section != Provision::Injury && (folded.contains(';') || clause.contains(':')) {
            return None;
        }
        item = Some(section);
    }
    item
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

fn injury(words: &[&str]) -> bool {
    let has = |term| words.contains(&term);
    let anatomic = lexicon::ANATOMY.split_ascii_whitespace().any(has);
    match words {
        ["открытый", "или", "закрытый", "перелом", ..] => anatomic,
        ["закрытое" | "открытое", "повреждение", ..] => {
            anatomic && has("разрывом")
        }
        ["повреждение", ..] => anatomic && has("открытое") && has("закрытое"),
        ["перелом", ..] => {
            anatomic
                && (has("или")
                    || has("либо")
                    || has("нарушением")
                    || has("сдавлением")
                    || has("отломков"))
        }
        ["рана", ..] => anatomic && has("проникающая"),
        ["ранение", ..] => anatomic && words.len() >= 3,
        ["вывих", ..] => has("позвонка") || has("позвонков"),
        ["травматический", "разрыв", ..] => has("диска") && has("сдавлением"),
        ["ушиб", ..] => has("синдромом") && anatomic,
        ["расстройство", ..] => has("кровообращения") && has("приводящее"),
        ["эмболия", ..] => has("сосудов") && has("или"),
        ["потеря", "речи", ..] => has("необратимая") && has("способности"),
        ["потеря", ..] => anatomic && (has("приравнивается") || has("отделение")),
        ["повреждения", ..] => has("оцениваются") && has("вред") && has("здоровью"),
        _ => false,
    }
}

fn definition(words: &[&str]) -> bool {
    let has = |term| words.contains(&term);
    match words {
        [
            "основное" | "сопутствующее",
            "заболевание",
            "заболевание",
            ..,
        ] => has("которое") && (has("вызывает") || has("приводит")),
        ["суррогатное", "материнство", "представляет", "собой", ..] => {
            has("вынашивание") && has("рождение") && has("ребенка")
        }
        ["моментом", "смерти", ..] => {
            has("является") && has("момент") && (has("мозга") || has("биологической"))
        }
        ["серьезная" | "нежелательная", ..] => {
            has("реакция") && has("организма") && (has("применением") || has("требующая"))
        }
        ["страховым", "случаем", ..] => {
            has("является") && has("вследствие") && has("исследованиях")
        }
        _ => false,
    }
}

fn procedure(words: &[&str]) -> bool {
    let has = |term| words.contains(&term);
    match words {
        ["трансплантация" | "пересадка", ..] => {
            has("органов")
                && has("только")
                && has("случае")
                && (has("применена") || has("проведена"))
        }
        ["медицинская", "стерилизация", ..] => {
            has("только") && has("проведена") && has("заявлению")
        }
        ["медицинское" | "профилактическое", "обследование", ..] => {
            has("проводится") && has("при") && has("показаниях")
        }
        ["не", "ранее", ..] => {
            has("момента")
                && has("обращения")
                && has("беременности")
                && (has("дней") || has("суток"))
        }
        ["при", "выявлении", ..] => has("плода") && has("направляется") && has("центр"),
        _ => false,
    }
}

fn sanitary(words: &[&str]) -> bool {
    let has = |term| words.contains(&term);
    match words {
        ["наибольшее", "эпидемиологическое", "значение", ..] => {
            has("имеют") && has("инфекции")
        }
        ["противоэпидемические", "мероприятия", ..] => {
            has("проводятся") && has("лиц") && has("контактировавших")
        }
        ["при", "выявлении", "очага", ..] => {
            has("инфекции") && has("принимаются") && has("лица")
        }
        _ => false,
    }
}

fn clinical_clause(words: &[&str]) -> Option<Provision> {
    let provision = if injury(words) {
        Provision::Injury
    } else if definition(words) {
        Provision::Definition
    } else if procedure(words) {
        Provision::Procedure
    } else if sanitary(words) {
        Provision::Sanitary
    } else {
        return None;
    };
    valid_roles(words, provision).then_some(provision)
}

fn valid_roles(words: &[&str], provision: Provision) -> bool {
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
            "закрытый" | "закрытое" | "закрытая" => {
                matches!(next, Some("перелом" | "повреждение" | "рана"))
            }
            "внутреннего" | "внутренних" => {
                matches!(next, Some("органа" | "органов"))
            }
            "позвонка" | "позвонков" => matches!(
                prev,
                Some(
                    "шейного"
                        | "грудного"
                        | "поясничного"
                        | "шейных"
                        | "грудных"
                        | "нескольких"
                )
            ),
            "у" => next == Some("плода"),
            _ => true,
        };
        let duration = provision == Provision::Sanitary
            && prev == Some("до")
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

fn covered(body: &str, provision: Provision, hit: &Hit) -> bool {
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
    if hit.kind != Kind::Patient && !general_role(span, hit.kind, provision) {
        return false;
    }
    // Search from every character boundary, including overlapping occurrences.
    // The encoder can stop inside a word. Only its verified completion may follow.
    body.char_indices().all(|(pos, _)| {
        let (before, rest) = body.split_at(pos);
        let Some(after) = rest.strip_prefix(span) else {
            return true;
        };
        (!span.starts_with(char::is_alphabetic) || !before.ends_with(char::is_alphabetic))
            && (!after.starts_with(char::is_alphabetic)
                || (hit.kind == Kind::Patient
                    && span.chars().count() >= 6
                    && span.ends_with(char::is_alphabetic)))
    })
}

fn general_role(span: &str, kind: Kind, provision: Provision) -> bool {
    let role: Vec<_> = span
        .split([',', ' ', '('])
        .filter(|w| !w.is_empty())
        .collect();
    let threshold = |words: &[&str]| {
        matches!(
            words,
            [
                "имеющего",
                "не",
                "менее",
                "двух" | "трех" | "четырех",
                "детей"
            ]
        )
    };
    match kind {
        Kind::Person if provision == Provision::Definition => matches!(
            role.as_slice(),
            ["суррогатной", "матерью", "женщиной"]
                | ["потенциальными", "родителями"]
                | ["одинокой", "женщиной"]
        ),
        Kind::Employee => provision == Provision::Procedure && threshold(&role),
        Kind::Person if provision == Provision::Procedure => {
            role.strip_prefix(&["гражданина"]).is_some_and(threshold)
        }
        Kind::Person | Kind::Address | Kind::Patient | Kind::CommercialSecret => false,
    }
}
