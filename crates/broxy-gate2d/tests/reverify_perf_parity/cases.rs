use super::oracle::{oracle_breaks, oracle_prefer, oracle_review};
use super::*;

pub(super) fn assert_with_markers_parity(
    text: &str,
    hits: &[Hit],
    markers: Markers,
    pred: impl Fn(&str, usize) -> bool,
) {
    let mut actual_views = Vec::new();
    let actual = with_markers(text, clone_hits(hits), markers, |v| {
        let call_idx = actual_views.len();
        actual_views.push(v.to_owned());
        pred(v, call_idx)
    })
    .map(|(h, n)| (normalize_hits(h), n));

    let mut oracle_views = Vec::new();
    let expected = oracle_review(
        text,
        clone_hits(hits),
        markers,
        oracle_breaks(text),
        None,
        |v, _| {
            let call_idx = oracle_views.len();
            oracle_views.push(v.to_owned());
            pred(v, call_idx)
        },
    )
    .map(|(h, n)| (normalize_hits(h), n));

    assert_eq!(actual, expected, "with_markers result drift");
    assert_eq!(actual_views, oracle_views, "with_markers view trace drift");
}

pub(super) fn assert_structured_parity(
    text: &str,
    hits: &[Hit],
    markers: Markers,
    pred: impl Fn(&str, bool, usize) -> bool,
) {
    let mut actual_trace = Vec::new();
    let actual = structured_local(text, clone_hits(hits), markers, |v, named| {
        let call_idx = actual_trace.len();
        actual_trace.push((v.to_owned(), named));
        pred(v, named, call_idx)
    })
    .map(|(h, n)| (normalize_hits(h), n));

    let mut oracle_trace = Vec::new();
    let expected = oracle_review(
        text,
        clone_hits(hits),
        markers,
        boundaries(text),
        Some(oracle_prefer),
        |v, named| {
            let call_idx = oracle_trace.len();
            oracle_trace.push((v.to_owned(), named));
            pred(v, named, call_idx)
        },
    )
    .map(|(h, n)| (normalize_hits(h), n));

    assert_eq!(actual, expected, "structured_local result drift");
    assert_eq!(
        actual_trace, oracle_trace,
        "structured_local view/named trace drift"
    );
}

// ---------------------------------------------------------------------------
// 1. 64 KiB multi-clause documents with hundreds of armored locks.
// ---------------------------------------------------------------------------

pub(super) fn build_large_locked_document() -> (String, Vec<Hit>) {
    let mut text = String::with_capacity(65_536);
    let mut hits = Vec::new();
    let aliases = ["@P", "@O", "@I", "@M", "@A", "@H"];
    let names = ["Лесов", "Зимов", "Орлов", "Власов", "Зорин"];

    let mut i = 0usize;
    while text.len() + 450 < 65_536 {
        let alias_prefix = aliases.get(i % aliases.len()).copied().unwrap_or("@P");
        let hex = format!("{i:08x}");
        let sep = match i % 5 {
            0 => ". ",
            1 => ";\n",
            2 => "! ",
            3 => "? ",
            _ => "\n",
        };
        if i.is_multiple_of(3) {
            let name_tag = if i < names.len() * 3 {
                let n = names.get((i / 3) % names.len()).copied().unwrap_or("Лесов");
                hits.push(hit(n, Kind::Person));
                n.to_owned()
            } else {
                let tag = format!("Имя{i:04}");
                hits.push(hit(&tag, Kind::Person));
                tag
            };
            let _ = write!(
                &mut text,
                "Клауза {i:04}: {alias_prefix}{i} клиент {name_tag} <tag{i:04}> и [ООО:{{{{ref:org_{hex}}}}}] по скидке {i:04}% (г. Тула, ул. Леса, д. 8) 52 шт. Далее деталь {i:04} {{{{ref:sec_{hex}}}}}{sep}",
            );
            hits.push(hit(&format!("скидке {i:04}%"), Kind::CommercialSecret));
        } else if i % 3 == 1 {
            let diag = format!("Диагноз{i:04}");
            let _ = write!(
                &mut text,
                "Запись {i:04}: {{{{ref:opaque@P{i}}}}} пациент {diag} и @P{i}@O{i} <49> без раскрытия лишнего контекста в протоколе {i:04}{sep}",
            );
            hits.push(hit(&diag, Kind::Patient));
        } else {
            let _ = write!(
                &mut text,
                "Раздел {i:04}: нейтральный справочный абзац без совпадений, но с замками {{{{ref:pii_{hex}}}}} и {alias_prefix}{} <note>{sep}",
                i + 500
            );
        }
        i += 1;
    }
    assert!(
        text.len() >= 60_000 && text.len() <= 65_536,
        "unexpected document size: {}",
        text.len()
    );
    (text, hits)
}
