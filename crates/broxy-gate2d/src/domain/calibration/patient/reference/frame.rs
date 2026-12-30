//! A grammatical relation and domain-specific evidence must occur together.
use super::{
    Provision,
    lexicon::{adjective, anatomy, disease, medical, noun, trauma},
};

pub(super) fn classify(clause: &str, words: &[&str]) -> Option<Provision> {
    if injury(words) {
        Some(Provision::Injury)
    } else if sanitary(words) {
        Some(Provision::Sanitary)
    } else if procedure(words) {
        Some(Provision::Procedure)
    } else if definition(clause, words) {
        Some(Provision::Definition)
    } else {
        None
    }
}

fn injury(words: &[&str]) -> bool {
    let has = |term| words.contains(&term);
    let anatomy_count = words.iter().filter(|w| anatomy(w)).take(2).count();
    let injury_head = words.iter().take(4).any(|w| trauma(w));
    let detail = words.iter().any(|w| {
        adjective(w, "проникающ травматическ закрыт")
            || noun(w, "нарушени сдавлени отломк разрыв синдром")
            || *w == "отломков"
    });
    if injury_head && anatomy_count > 0 {
        return detail
            || (anatomy_count > 1 && (has("или") || has("и") || has("либо")))
            || words.first().is_some_and(|w| noun(w, "ранени вывих"));
    }
    match words {
        ["расстройство", ..] => has("кровообращения") && has("приводящее"),
        ["эмболия", ..] => has("сосудов") && has("или"),
        ["потеря", ..] => {
            (has("речи") && has("необратимая") && has("способности"))
                || (anatomy_count > 0 && (has("приравнивается") || has("отделение")))
        }
        ["повреждения", ..] => has("оцениваются") && has("вред") && has("здоровью"),
        _ => false,
    }
}

fn definition(clause: &str, words: &[&str]) -> bool {
    let Some((head, tail)) = words.split_first() else {
        return false;
    };
    let relation = clause
        .split_ascii_whitespace()
        .any(|s| matches!(s, "-" | "–" | "—"))
        || tail.iter().any(|w| {
            matches!(
                *w,
                "является"
                    | "являются"
                    | "означает"
                    | "понимается"
                    | "понимаются"
                    | "считается"
                    | "считаются"
                    | "признается"
                    | "признаются"
            )
        })
        || tail
            .windows(2)
            .any(|p| p == ["представляет", "собой"] || p == ["представляют", "собой"])
        || (clause.contains(',') && tail.contains(&"которое"));
    let subject = medical(head)
        || noun(head, "момент случа")
        || adjective(head, "страхов")
        || (*head == "под" && tail.first().is_some_and(|w| medical(w)));
    relation && subject && tail.iter().filter(|w| medical(w)).take(2).count() == 2
}

fn procedure(words: &[&str]) -> bool {
    let has = |term| words.contains(&term);
    let practice = words.iter().any(|w| {
        noun(
            w,
            "обследовани вмешательств трансплантаци пересадк стерилизаци помощ лечени переливани",
        )
    });
    let action = words.iter().any(|w| {
        matches!(
            *w,
            "проводится"
                | "осуществляется"
                | "допускается"
                | "оказывается"
                | "подлежит"
                | "подлежат"
                | "применяется"
        )
    }) || words.windows(3).any(|p| {
        matches!(
            p,
            [
                "может",
                "быть",
                "проведена" | "проведен" | "проведено" | "применена"
            ]
        )
    });
    let condition = has("при") || has("только") || has("по") || has("случае");
    let referral = has("выявлении") && has("направляется") && has("центр");
    let delay = words.starts_with(&["не", "ранее"])
        && has("момента")
        && has("обращения")
        && (has("дней") || has("суток"))
        && words.iter().any(|w| medical(w));
    delay || (practice && condition && (action || referral))
}

fn sanitary(words: &[&str]) -> bool {
    let has = |term| words.contains(&term);
    if !words.iter().any(|word| disease(word)) {
        return false;
    }
    let outbreak = has("выявлении") && words.iter().any(|word| noun(word, "очаг"));
    let isolation = words.windows(2).any(|pair| pair == ["не", "принимаются"])
        || has("отстраняются")
        || has("изолируются");
    let measure = words
        .iter()
        .any(|w| adjective(w, "противоэпидемическ санитарн"))
        && has("мероприятия")
        && has("проводятся");
    let significance = has("эпидемиологическое") && has("значение") && has("имеют");
    (outbreak && isolation && words.iter().any(|w| noun(w, "лиц"))) || measure || significance
}
