//! Parity and scaling tests comparing optimized `broxy_gate2d::domain::reverify`
//! against an exact baseline oracle matching commit `40d33fcb1d21`.

use broxy_gate2d::domain::{
    adjudicate::{boundaries, strictest},
    defense::{Mode, compose},
    reverify::{Markers, apply, structured, structured_local, with_markers},
    wire::{Hit, Kind},
};
use broxy_proxy::domain::gate2_proto::{armored_ranges, reverify_ranges};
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

#[path = "reverify_perf_parity/cases.rs"]
mod cases;
#[path = "reverify_perf_parity/oracle.rs"]
mod oracle;

use cases::{assert_structured_parity, assert_with_markers_parity, build_large_locked_document};

#[test]
fn review_parity_on_64kib_protected_text() -> Result<(), &'static str> {
    let (text, hits) = build_large_locked_document();
    let lock_count = reverify_ranges(&text).len();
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
fn review_parity_on_64kib_plain_text() -> Result<(), &'static str> {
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
// 2. Adversarial nested/overlapping lock protection in `exact` (no bypass!).
// ---------------------------------------------------------------------------

#[test]
fn truncated_reference_is_scannable_but_not_rewritable() {
    let text = "До {{ref:open @P1 хвост";
    let aliases = armored_ranges(text);
    assert_eq!(aliases.len(), 1);
    assert_eq!(text.get(aliases[0].clone()), Some("@P1"));
    let attempt = |needle| apply(text, vec![hit(needle, Kind::Person)], |_| true);
    assert!(attempt("До").is_ok());
    for needle in ["open", "@P1", "хвост"] {
        assert_eq!(attempt(needle).err(), Some("unverifiable region"));
    }
    let closed = "До {{ref:closed}} хвост";
    assert!(apply(closed, vec![hit("хвост", Kind::Person)], |_| true).is_ok());
}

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
// 3. Boundary errors and subtle clause-merging parity with `40d33fc`.
// ---------------------------------------------------------------------------

#[test]
fn boundary_errors_and_clause_rules_match_40d33fc_oracle() -> Result<(), &'static str> {
    // The Hybrid path uses the same protected ranges for exact matches and widening.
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

#[test]
fn hybrid_repeated_matches_preserve_separate_locks_and_reject_overlaps() -> Result<(), &'static str>
{
    let text = "Лево @P1@P2 до метки {{ref:item}}. Право @P3 за метки @P4.";
    let hybrid = |word| {
        compose(
            text,
            vec![vec![hit(word, Kind::CommercialSecret)]],
            Mode::Hybrid,
            false,
        )
    };
    let out = hybrid("метки")?.ok_or("unexpected block")?;
    assert_eq!(
        normalize_hits(out),
        ["Лево", "до метки", "Право", "за метки"].map(|s| (s.to_owned(), Kind::CommercialSecret))
    );
    for word in ["@P2", "item", "метки @P4"] {
        assert_eq!(hybrid(word).err(), Some("armored range"));
    }
    Ok(())
}
