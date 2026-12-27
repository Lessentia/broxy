//! Parity and scaling tests comparing optimized `broxy_gate2d::domain::reverify`
//! against an exact baseline oracle matching commit `40d33fcb1d21`.

use broxy_gate2d::domain::{
    adjudicate::{boundaries, strictest},
    defense::{Mode, compose},
    reverify::{Markers, apply, structured, structured_local, widen, with_markers},
    wire::{Hit, Kind},
};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::ops::Range;

type Piece = (Range<usize>, Kind);
type Resolve = fn(Kind, Kind) -> Result<Kind, &'static str>;

fn hit(substring: &str, kind: Kind) -> Hit {
    Hit {
        substring: substring.to_owned(),
        kind,
    }
}

fn clone_hits(hits: &[Hit]) -> Vec<Hit> {
    hits.iter()
        .map(|h| Hit {
            substring: h.substring.clone(),
            kind: h.kind,
        })
        .collect()
}

fn normalize_hits(hits: Vec<Hit>) -> Vec<(String, Kind)> {
    hits.into_iter().map(|h| (h.substring, h.kind)).collect()
}

fn inverted_range(start: usize, end: usize) -> Range<usize> {
    start..end
}

// ---------------------------------------------------------------------------
// Exact 40d33fc reference oracle (pre-optimization linear algorithms).
// ---------------------------------------------------------------------------

fn oracle_breaks(text: &str) -> Vec<usize> {
    let mut points = vec![0];
    for (i, c) in text.char_indices() {
        if matches!(c, '\n' | ';' | '!' | '?')
            || (c == '.'
                && text
                    .get(i + 1..)
                    .and_then(|s| s.chars().next())
                    .is_none_or(char::is_whitespace))
        {
            points.push(i);
            points.push(i + c.len_utf8());
        }
    }
    points.push(text.len());
    points
}

fn oracle_expand(
    text: &str,
    range: Range<usize>,
    points: &[usize],
) -> Result<Range<usize>, &'static str> {
    let left = points
        .iter()
        .copied()
        .take_while(|i| *i <= range.start)
        .last()
        .ok_or("clause head")?;
    let right = points
        .iter()
        .copied()
        .find(|i| *i >= range.end)
        .ok_or("clause tail")?;
    let clause = text.get(left..right).ok_or("bad clause")?;
    Ok(
        (left + clause.len() - clause.trim_start().len()).min(range.start)
            ..(left + clause.trim_end().len()).max(range.end),
    )
}

fn oracle_combine(a: Kind, b: Kind) -> Result<Kind, &'static str> {
    use Kind::{Address, CommercialSecret, Employee, Patient, Person};
    match (a, b) {
        (Person | Address, kind) => Ok(kind),
        (kind, Person | Address) => Ok(kind),
        (Patient, Patient) | (Employee, Employee) | (CommercialSecret, CommercialSecret) => Ok(a),
        (Patient, Employee | CommercialSecret)
        | (Employee, Patient | CommercialSecret)
        | (CommercialSecret, Patient | Employee) => Err("conflicting context classes"),
    }
}

fn oracle_prefer(a: Kind, b: Kind) -> Result<Kind, &'static str> {
    Ok(strictest(a, b))
}

fn oracle_marker(kind: Kind, markers: Markers) -> &'static str {
    if matches!(markers, Markers::Blank) {
        return " ";
    }
    if matches!(markers, Markers::Codes) {
        return match kind {
            Kind::Person => "[P]",
            Kind::Employee => "[E]",
            Kind::Patient => "[M]",
            Kind::Address => "[A]",
            Kind::CommercialSecret => "[C]",
        };
    }
    match kind {
        Kind::Person => "[ЛИЦО]",
        Kind::Employee => "[СОТРУДНИК]",
        Kind::Patient => "[ПАЦИЕНТ]",
        Kind::Address => "[АДРЕС]",
        Kind::CommercialSecret => "[УСЛОВИЕ]",
    }
}

fn oracle_exact(
    text: &str,
    hits: Vec<Hit>,
    rule: Option<Resolve>,
) -> Result<Vec<Piece>, &'static str> {
    let resolve = rule.unwrap_or(|_, _| Err("ambiguous overlap"));
    let locks = armored_ranges(text);
    let mut parts = Vec::new();
    for hit in hits {
        if hit.substring.is_empty() || !text.contains(&hit.substring) {
            return Err("empty prediction");
        }
        for (a, s) in text.match_indices(&hit.substring) {
            let b = a + s.len();
            if parts.len() >= 8192 || locks.iter().any(|r| r.start < b && a < r.end) {
                return Err("unverifiable region");
            }
            parts.push((a..b, hit.kind));
        }
    }
    parts.sort_by_key(|(r, _)| r.start);
    let mut merged: Vec<Piece> = Vec::new();
    for (r, k) in parts {
        if let Some((last, class)) = merged.last_mut()
            && (last.end > r.start
                || (rule.is_some()
                    && *class == k
                    && text.get(last.end..r.start).is_some_and(|s| {
                        s.len() <= 4 && s.chars().all(|c| matches!(c, ' ' | '\u{a0}' | '\t'))
                    })))
        {
            *class = resolve(*class, k)?;
            last.end = last.end.max(r.end);
        } else {
            merged.push((r, k));
        }
    }
    Ok(merged)
}

fn oracle_residual(
    text: &str,
    clause: &Range<usize>,
    parts: &[Piece],
    markers: Markers,
) -> Result<String, &'static str> {
    let mut left = clause.start;
    let mut output = String::new();
    for (r, kind) in parts {
        output.push_str(text.get(left..r.start).ok_or("bad mask head")?);
        output.push_str(oracle_marker(*kind, markers));
        left = r.end;
    }
    output.push_str(text.get(left..clause.end).ok_or("bad mask tail")?);
    Ok(output)
}

fn oracle_widen(
    text: &str,
    clause: Range<usize>,
    kind: Kind,
    result: &mut Vec<Piece>,
) -> Result<(), &'static str> {
    let mut left = clause.start;
    let mut add = |r: Range<usize>| -> Result<(), &'static str> {
        let raw = text.get(r.clone()).ok_or("split lock")?;
        if !raw.trim().is_empty() {
            result.push((
                r.end - raw.trim_start().len()..r.start + raw.trim_end().len(),
                kind,
            ));
        }
        Ok(())
    };
    for r in armored_ranges(text) {
        if r.start >= clause.end || r.end <= clause.start {
            continue;
        }
        if r.start < clause.start || r.end > clause.end {
            return Err("partial lock");
        }
        if left < r.start {
            add(left..r.start)?;
        }
        left = left.max(r.end);
    }
    add(left..clause.end)
}

fn oracle_merge_with(
    source: &str,
    mut spans: Vec<Piece>,
    resolve: Resolve,
) -> Result<Vec<Hit>, &'static str> {
    spans.sort_by_key(|(range, _)| range.start);
    let mut merged: Vec<Piece> = Vec::new();
    for (range, kind) in spans {
        if range.is_empty() || source.get(range.clone()).is_none() {
            return Err("bad byte range");
        }
        if let Some((last, class)) = merged.last_mut()
            && range.start < last.end
        {
            *class = resolve(*class, kind)?;
            last.end = last.end.max(range.end);
        } else {
            merged.push((range, kind));
        }
    }
    let mut seen = BTreeMap::new();
    let mut result: Vec<Hit> = Vec::new();
    for (range, kind) in merged {
        let value = source.get(range).ok_or("span range")?;
        if let Some(&index) = seen.get(value) {
            let previous: &mut Hit = result.get_mut(index).ok_or("missing span")?;
            previous.kind = resolve(previous.kind, kind)?;
        } else {
            seen.insert(value, result.len());
            result.push(Hit {
                substring: value.into(),
                kind,
            });
        }
    }
    Ok(result)
}

fn oracle_review(
    text: &str,
    hits: Vec<Hit>,
    markers: Markers,
    points: Vec<usize>,
    rule: Option<Resolve>,
    mut is_clear: impl FnMut(&str, bool) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    let resolve = rule.unwrap_or(oracle_combine);
    let parts = oracle_exact(text, hits, rule)?;
    let mut i = 0;
    let mut result = Vec::new();
    let mut promoted = 0;
    while let Some((r, kind)) = parts.get(i) {
        let mut clause = oracle_expand(text, r.clone(), &points)?;
        if rule.is_some() {
            for (other, _) in parts.iter().skip(i + 1) {
                if other.start >= clause.end {
                    break;
                }
                if other.end > clause.end {
                    clause.end = oracle_expand(text, other.clone(), &points)?.end;
                }
            }
        }
        let j = parts.partition_point(|(p, _)| p.start < clause.end);
        let group = parts.get(i..j).ok_or("crossed clauses")?;
        if group.is_empty() || group.iter().any(|(p, _)| p.end > clause.end) {
            return Err("split span");
        }
        let view = oracle_residual(text, &clause, group, markers)?;
        let named = group.iter().any(|(r, k)| {
            *k == Kind::Person
                && text.get(r.clone()).is_some_and(|s| {
                    s.starts_with(char::is_uppercase)
                        && s.chars().nth(1).is_some()
                        && !s.contains(char::is_numeric)
                })
        });
        if is_clear(&view, named) {
            result.extend_from_slice(group);
        } else {
            let class = group
                .iter()
                .try_fold(*kind, |k, (_, other)| resolve(k, *other))?;
            oracle_widen(text, clause, class, &mut result)?;
            promoted += 1;
        }
        i = j;
    }
    Ok((oracle_merge_with(text, result, resolve)?, promoted))
}

fn assert_with_markers_parity(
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

fn assert_structured_parity(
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
// 1. Direct `widen` parity across adjacent, nested, partial, and error cases.
// ---------------------------------------------------------------------------

#[test]
fn widen_parity_across_adjacent_nested_partial_and_error_locks() -> Result<(), &'static str> {
    let check = |text: &str, clause: Range<usize>, kind: Kind| {
        let mut actual_out = Vec::new();
        let actual = widen(text, clause.clone(), kind, &mut actual_out);
        let mut oracle_out = Vec::new();
        let expected = oracle_widen(text, clause.clone(), kind, &mut oracle_out);
        assert_eq!(
            actual, expected,
            "widen status mismatch for {clause:?} in {text:?}"
        );
        if actual.is_ok() {
            assert_eq!(
                actual_out, oracle_out,
                "widen spans mismatch for {clause:?} in {text:?}"
            );
        }
    };

    // Lock-free text including angle tags and plain brackets (not armored locks).
    let plain = "  Условия <tag> [черновик] <49> по договору  ";
    check(plain, 0..plain.len(), Kind::CommercialSecret);
    check(plain, 2..plain.len() - 2, Kind::Person);
    check(plain, 0..0, Kind::Person);

    // Adjacent locks: clause covering both, starting between them, and ending between them.
    let adjacent = concat!(
        "Начало @P1@P2 {{",
        "ref:sec_0123abcd}}{{",
        "ref:sec_4567ef89}} [ООО:{{",
        "ref:org_0123abcd}}]@O9 конец"
    );
    let p2 = adjacent.find("@P2").ok_or("@P2")?;
    let ref2 = adjacent
        .find(concat!("{{", "ref:sec_4567ef89}}"))
        .ok_or("ref2")?;
    let o9 = adjacent.find("@O9").ok_or("@O9")?;
    for clause in [
        0..adjacent.len(),
        p2..adjacent.len(),
        0..p2,
        ref2..adjacent.len(),
        0..ref2,
        o9..adjacent.len(),
        0..o9,
        p2..o9,
        p2..p2,
        p2 + 1..adjacent.len(),
        0..p2 + 1,
    ] {
        check(adjacent, clause, Kind::Employee);
    }

    // Nested locks: semantic token enclosing {{ref:...}}, {{ref:...}} enclosing @P1,
    // and deeply nested unclosed/closed {{ref:...}} with 40 inner @P aliases (non-monotonic end!).
    let nested = concat!(
        "тайна {{",
        "ref:opaque@P1}} и [ООО:{{",
        "ref:org_0123abcd}}] после"
    );
    let at_inner = nested.find("@P1").ok_or("@P1")?;
    let org_ref = concat!("{{", "ref:org_0123abcd}}");
    let org_inner = nested.find(org_ref).ok_or("org_inner")?;
    for clause in [
        0..nested.len(),
        at_inner..at_inner + 3,
        at_inner + 3..nested.len(),
        org_inner..org_inner + org_ref.len(),
        org_inner + 4..nested.len(),
    ] {
        check(nested, clause, Kind::Patient);
    }

    let mut deep_closed = String::from("До {{ref:bulk");
    for idx in 1..=40 {
        let _ = write!(&mut deep_closed, " @P{idx}");
    }
    deep_closed.push_str(" secret}} после");
    let secret_pos = deep_closed.find("secret").ok_or("secret")?;
    for clause in [
        0..deep_closed.len(),
        secret_pos..deep_closed.len(),
        secret_pos..secret_pos + 6,
        0..secret_pos + 6,
    ] {
        check(&deep_closed, clause, Kind::CommercialSecret);
    }

    let mut deep_unclosed = String::from("До {{ref:unclosed");
    for idx in 1..=40 {
        let _ = write!(&mut deep_unclosed, " @P{idx}");
    }
    deep_unclosed.push_str(" tail");
    let tail_pos = deep_unclosed.find("tail").ok_or("tail")?;
    check(&deep_unclosed, 0..deep_unclosed.len(), Kind::Person);
    check(&deep_unclosed, tail_pos..deep_unclosed.len(), Kind::Person);
    check(&deep_unclosed, tail_pos..tail_pos, Kind::Person);

    // Partially overlapping locks: outer `{{ref:...}}` overlaps inner semantic token `[ООО:...]`.
    let partial_overlap = concat!("до {{", "ref:x[ООО:{{", "ref:org_0123abcd}}] после");
    let close_braces = partial_overlap.find("}}").ok_or("}}")? + 2;
    let open_bracket = partial_overlap.find('[').ok_or("[")?;
    for clause in [
        0..partial_overlap.len(),
        0..close_braces,
        open_bracket..partial_overlap.len(),
        close_braces..partial_overlap.len(),
    ] {
        check(partial_overlap, clause, Kind::CommercialSecret);
    }

    // Invalid UTF-8 boundary (`split lock`) and inverted range.
    let cyr = "Кириллица @P1 текст";
    check(cyr, 1..cyr.len(), Kind::Person);
    check(cyr, 0..cyr.len() - 1, Kind::Person);
    check(cyr, inverted_range(12, 4), Kind::Person);
    let inside_lock = concat!("а {{", "ref:0123456789abcdef}} б");
    check(inside_lock, inverted_range(16, 10), Kind::Person);

    // Clause containing only locks and whitespace emits zero spans.
    let only_locks = concat!("  @P1   {{", "ref:sec_0123abcd}}  ");
    check(only_locks, 0..only_locks.len(), Kind::Person);
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. 64 KiB multi-clause documents with hundreds of armored locks.
// ---------------------------------------------------------------------------

fn build_large_locked_document() -> (String, Vec<Hit>) {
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

#[test]
fn review_parity_on_64kib_multiclause_documents_with_hundreds_of_locks() -> Result<(), &'static str>
{
    let (text, hits) = build_large_locked_document();
    let lock_count = armored_ranges(&text).len();
    assert!(
        lock_count >= 500,
        "expected hundreds of locks, got {lock_count}"
    );

    // Every Markers variant, both all-promoted (exercises widen hundreds of times) and alternating.
    for markers in [Markers::Words, Markers::Codes, Markers::Blank] {
        assert_with_markers_parity(&text, &hits, markers, |_, _| false);
        assert_with_markers_parity(&text, &hits, markers, |_, _| true);
        assert_with_markers_parity(&text, &hits, markers, |view, step| {
            step.is_multiple_of(2) || view.contains("<tag")
        });
    }

    assert_structured_parity(&text, &hits, Markers::Blank, |_, _, _| false);
    assert_structured_parity(&text, &hits, Markers::Codes, |view, named, _| {
        named && !view.contains("[C]")
    });

    // Also verify `apply` and `structured` wrapper entry points directly.
    let (apply_hits, apply_promoted) = apply(&text, clone_hits(&hits), |_| false)?;
    let (wm_hits, wm_promoted) = with_markers(&text, clone_hits(&hits), Markers::Words, |_| false)?;
    assert_eq!(normalize_hits(apply_hits), normalize_hits(wm_hits));
    assert_eq!(apply_promoted, wm_promoted);
    assert!(apply_promoted >= 180);

    let (st_hits, st_promoted) = structured(&text, clone_hits(&hits), Markers::Codes, |_| false)?;
    let (sl_hits, sl_promoted) =
        structured_local(&text, clone_hits(&hits), Markers::Codes, |_, _| false)?;
    assert_eq!(normalize_hits(st_hits), normalize_hits(sl_hits));
    assert_eq!(st_promoted, sl_promoted);
    Ok(())
}

#[test]
fn review_parity_on_64kib_lock_free_document_and_empty_hits() -> Result<(), &'static str> {
    let mut text = String::with_capacity(65_536);
    let mut hits = Vec::new();
    let mut i = 0usize;
    while text.len() + 300 < 65_536 {
        let fam = format!("Фамилия{i:04}");
        let _ = writeln!(
            &mut text,
            "Пункт {i:04}: условие <section-{i:04}> [заметка] по ставке {i:04} руб. при 52 шт. Далее сотрудник {fam} в г. Тула, ул. Леса."
        );
        if i.is_multiple_of(2) {
            hits.push(hit(&fam, Kind::Employee));
        }
        i += 1;
    }
    assert!(!text.contains(['@', '{']));
    assert!(text.len() >= 60_000 && text.len() <= 65_536);

    assert_with_markers_parity(&text, &hits, Markers::Words, |_, _| false);
    assert_structured_parity(&text, &hits, Markers::Blank, |_, named, _| named);

    // Empty hits fast-exit parity on both lock-free and locked documents.
    assert_with_markers_parity(&text, &[], Markers::Words, |_, _| false);
    assert_structured_parity(&text, &[], Markers::Blank, |_, _, _| false);
    let (locked_text, _) = build_large_locked_document();
    assert_with_markers_parity(&locked_text, &[], Markers::Codes, |_, _| false);
    assert_structured_parity(&locked_text, &[], Markers::Codes, |_, _, _| false);

    // `structured_local` must still inject deterministic Russian identity-doc hits when `hits` is empty.
    let doc_text = "Договор поставки.\nСНИЛС: 901-301-232 23";
    let (out, promoted) = structured_local(doc_text, Vec::new(), Markers::Blank, |_, _| true)?;
    assert_eq!(promoted, 0);
    assert!(out.iter().any(|h| h.substring.contains("901-301-232 23")));
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Adversarial nested/overlapping lock protection in `exact` (no bypass!).
// ---------------------------------------------------------------------------

#[test]
fn nested_and_overlapping_locks_cannot_be_bypassed_in_exact() {
    let mut deep_closed = String::from("Начало {{ref:head");
    for idx in 1..=40 {
        let _ = write!(&mut deep_closed, " @P{idx}");
    }
    deep_closed.push_str(" secret}} конец");

    let mut deep_unclosed = String::from("Начало {{ref:unclosed");
    for idx in 1..=40 {
        let _ = write!(&mut deep_unclosed, " @P{idx}");
    }
    deep_unclosed.push_str(" secret");

    let semantic = concat!("Начало [ООО:{{", "ref:org_0123abcd}}] конец");
    let partial_overlap = concat!("Начало {{", "ref:x[ООО:{{", "ref:org_0123abcd}}] конец");

    for (text, needle) in [
        (deep_closed.as_str(), "secret"),
        (deep_unclosed.as_str(), "secret"),
        (semantic, "ООО"),
        (semantic, "org_0123abcd"),
        (partial_overlap, "]"),
        ("Текст @P1@P2 рядом", "@P2"),
    ] {
        let hits = [hit(needle, Kind::Person)];
        assert_eq!(
            apply(text, clone_hits(&hits), |_| true).err(),
            Some("unverifiable region"),
            "apply failed to reject lock overlap for {needle:?} in {text:?}"
        );
        assert_with_markers_parity(text, &hits, Markers::Words, |_, _| true);
        assert_structured_parity(text, &hits, Markers::Blank, |_, _, _| true);
    }
}

// ---------------------------------------------------------------------------
// 4. Boundary errors and subtle clause-merging parity with `40d33fc`.
// ---------------------------------------------------------------------------

#[test]
fn boundary_errors_and_clause_rules_match_40d33fc_oracle() -> Result<(), &'static str> {
    // `armored range` and `Mode::Hybrid` widening via `defense::compose` -> `reverify::widen`.
    let hybrid_text = concat!(
        "Вводная. @P1@O2 Условие 15% по проекту [ООО:{{",
        "ref:org_0123abcd}}] итог. Финал."
    );
    assert_eq!(
        compose(
            hybrid_text,
            vec![vec![hit("@O2", Kind::CommercialSecret)]],
            Mode::Hybrid,
            false
        )
        .err(),
        Some("armored range")
    );
    let hybrid_out = compose(
        hybrid_text,
        vec![vec![hit("15%", Kind::CommercialSecret)]],
        Mode::Hybrid,
        false,
    )?
    .ok_or("unexpected block")?;
    assert_eq!(
        normalize_hits(hybrid_out),
        vec![
            ("Условие 15% по проекту".to_owned(), Kind::CommercialSecret),
            ("итог".to_owned(), Kind::CommercialSecret),
        ]
    );

    // `empty prediction`: empty string and absent substring.
    assert_with_markers_parity(
        "Привет мир.",
        &[hit("", Kind::Person)],
        Markers::Words,
        |_, _| true,
    );
    assert_with_markers_parity(
        "Привет мир.",
        &[hit("нет в тексте", Kind::Person)],
        Markers::Words,
        |_, _| true,
    );
    assert_eq!(
        apply("Привет мир.", vec![hit("нет", Kind::Person)], |_| true).err(),
        Some("empty prediction")
    );

    // `ambiguous overlap` under `apply`/`with_markers`, vs `prefer` under `structured`.
    let overlap_text = "Ян Борисов получил отчёт.";
    let overlap_hits = [hit("Ян", Kind::Person), hit("Ян Борисов", Kind::Employee)];
    assert_eq!(
        apply(overlap_text, clone_hits(&overlap_hits), |_| true).err(),
        Some("ambiguous overlap")
    );
    assert_with_markers_parity(overlap_text, &overlap_hits, Markers::Words, |_, _| true);
    assert_structured_parity(overlap_text, &overlap_hits, Markers::Codes, |_, _, _| false);

    // Duplicate identical hit under `apply` (`ambiguous overlap`) vs `structured` (`Ok`).
    let dup_hits = [hit("Борисов", Kind::Person), hit("Борисов", Kind::Person)];
    assert_with_markers_parity(overlap_text, &dup_hits, Markers::Words, |_, _| true);
    assert_structured_parity(overlap_text, &dup_hits, Markers::Blank, |_, _, _| true);

    // `conflicting context classes` under `apply` vs `strictest` under `structured`.
    let conflict_text = "Диагноз бронхит и скидка 12%.";
    let conflict_hits = [
        hit("бронхит", Kind::Patient),
        hit("12%", Kind::CommercialSecret),
    ];
    assert_eq!(
        apply(conflict_text, clone_hits(&conflict_hits), |_| false).err(),
        Some("conflicting context classes")
    );
    assert_with_markers_parity(conflict_text, &conflict_hits, Markers::Words, |_, _| false);
    assert_structured_parity(conflict_text, &conflict_hits, Markers::Blank, |_, _, _| {
        false
    });

    // `partial lock`: lock split by sentence delimiter promoted via `is_clear = false`.
    let cut_lock = "тайна {{ref:opaque. продолжение}} после";
    let cut_hits = [hit("тайна", Kind::Patient)];
    assert_eq!(
        apply(cut_lock, clone_hits(&cut_hits), |_| false).err(),
        Some("partial lock")
    );
    assert_with_markers_parity(cut_lock, &cut_hits, Markers::Words, |_, _| false);
    assert_structured_parity(cut_lock, &cut_hits, Markers::Blank, |_, _, _| false);

    // `split span`: second hit starts in clause 1 and crosses into clause 2.
    // Under `apply` (`rule = None`), this fails with `Err("split span")`;
    // under `structured` (`rule = Some(prefer)`), clause extends across both sentences.
    let split_text = "Иван клиент. Петров договор.";
    let split_hits = [
        hit("Иван", Kind::Person),
        hit("клиент. Петров", Kind::Person),
    ];
    assert_eq!(
        apply(split_text, clone_hits(&split_hits), |_| true).err(),
        Some("split span")
    );
    assert_with_markers_parity(split_text, &split_hits, Markers::Words, |_, _| true);
    assert_structured_parity(split_text, &split_hits, Markers::Words, |_, _, _| false);

    // Span limit `>= 8192` -> `Err("unverifiable region")`.
    let many_a = "а ".repeat(8200);
    assert_eq!(
        apply(&many_a, vec![hit("а", Kind::Person)], |_| true).err(),
        Some("unverifiable region")
    );
    assert_with_markers_parity(
        &many_a,
        &[hit("а", Kind::Person)],
        Markers::Blank,
        |_, _| true,
    );

    // Whitespace bridging boundaries (`<= 4` bytes of `' ' | '\u{a0}' | '\t'` vs `> 4` bytes).
    for spaced in [
        "Ян Зимов",
        "Ян\tЗимов",
        "Ян\u{a0}\u{a0}Зимов",
        "Ян     Зимов",
        "Ян\u{a0}\u{a0}\u{a0}Зимов",
        "Ян. Зимов",
    ] {
        let pair = [hit("Ян", Kind::Person), hit("Зимов", Kind::Person)];
        assert_with_markers_parity(spaced, &pair, Markers::Blank, |_, _| true);
        assert_structured_parity(spaced, &pair, Markers::Blank, |_, _, _| true);
    }
    Ok(())
}
