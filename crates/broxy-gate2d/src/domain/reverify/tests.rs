use super::*;
use crate::domain::defense::expand;
use std::fmt::Write;

fn inverted_range(start: usize, end: usize) -> Range<usize> {
    start..end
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
    for r in reverify_ranges(text) {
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

fn check_widen(text: &str, clause: Range<usize>, kind: Kind) {
    let mut actual_out = Vec::new();
    let actual = widen(text, clause.clone(), kind, &mut actual_out);
    let mut cached_out = Vec::new();
    let cached = widen_with_locks(
        text,
        clause.clone(),
        kind,
        &ArmoredLocks::scan(text),
        &mut cached_out,
    );
    let mut oracle_out = Vec::new();
    let expected = oracle_widen(text, clause.clone(), kind, &mut oracle_out);
    assert_eq!(
        actual, expected,
        "widen status mismatch for {clause:?} in {text:?}"
    );
    assert_eq!(
        cached, expected,
        "widen_with_locks status mismatch for {clause:?} in {text:?}"
    );
    if actual.is_ok() {
        assert_eq!(
            actual_out, oracle_out,
            "widen spans mismatch for {clause:?} in {text:?}"
        );
        assert_eq!(
            cached_out, oracle_out,
            "widen_with_locks spans mismatch for {clause:?} in {text:?}"
        );
    }
}

#[test]
fn expand_clause_matches_linear_expand_including_errors() {
    let text = "Альфа.  Бета!\nГамма";
    let pts = breaks(text);
    let eq = |r: Range<usize>, p: &[usize]| {
        assert_eq!(expand_clause(text, r.clone(), p), expand(text, r, p));
    };
    for range in [0..4, 0..10, 13..21, 23..text.len()] {
        eq(range, &pts);
    }
    eq(2..4, &[0, 0, 10, 10]);
    let bad = [0, 1, text.len()];
    assert_eq!(expand_clause(text, 0..2, &[5, 10]), Err("clause head"));
    assert_eq!(expand_clause(text, 0..12, &[0, 10]), Err("clause tail"));
    assert_eq!(expand_clause(text, 0..1, &bad), Err("bad clause"));
    assert_eq!(expand_clause(text, 1..2, &bad), Err("bad clause"));
}

#[test]
fn armored_locks_merge_overlaps_but_preserve_adjacent_boundaries() {
    let text = concat!(
        "А @P1@P2 {{",
        "ref:x@P3}} [ООО:{{",
        "ref:org_0123abcd}}] конец"
    );
    let locks = ArmoredLocks::scan(text);
    assert!(locks.0.windows(2).all(|w| {
        matches!(w, [a, b] if a.start < a.end && a.end <= b.start && b.start < b.end)
    }));
    assert_eq!(locks.0.len(), 4);
}

#[test]
fn widen_handles_zero_one_and_many_locks_with_linear_parity() -> Result<(), &'static str> {
    // 0 locks: lock-free text including angle tags and plain brackets.
    let plain = "  Условия <tag> [черновик] <49> по договору  ";
    check_widen(plain, 0..plain.len(), Kind::CommercialSecret);
    check_widen(plain, 2..plain.len() - 2, Kind::Person);
    check_widen(plain, 0..0, Kind::Person);

    // 1 lock and whitespace-only segments between locks.
    let single = "До @P1 после";
    let at_p1 = single.find("@P1").ok_or("@P1")?;
    for clause in [
        0..single.len(),
        0..at_p1,
        at_p1..single.len(),
        at_p1 + 1..single.len(),
    ] {
        check_widen(single, clause, Kind::Person);
    }
    let only_locks = concat!("  @P1   {{", "ref:sec_0123abcd}}  ");
    check_widen(only_locks, 0..only_locks.len(), Kind::Person);

    // N locks across a multi-clause document (checks binary-search positioning across many locks).
    let mut many = String::new();
    for i in 0..120usize {
        let _ = write!(&mut many, "Фраза {i:03} @P{i} итог {i:03}. ");
    }
    let mid_start = many.find("Фраза 060").ok_or("mid_start")?;
    let mid_end = many.find("Фраза 065").ok_or("mid_end")?;
    let lock_mid = many.find("@P62").ok_or("@P62")?;
    for clause in [
        0..many.len(),
        mid_start..mid_end,
        mid_start..lock_mid + 2,
        lock_mid + 2..mid_end,
    ] {
        check_widen(&many, clause, Kind::Employee);
    }
    Ok(())
}

#[test]
fn widen_preserves_adjacent_lock_boundaries() -> Result<(), &'static str> {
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
        check_widen(adjacent, clause, Kind::Employee);
    }
    Ok(())
}

#[test]
fn widen_handles_nested_and_deeply_nested_locks() -> Result<(), &'static str> {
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
        check_widen(nested, clause, Kind::Patient);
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
        check_widen(&deep_closed, clause, Kind::CommercialSecret);
    }

    let mut deep_unclosed = String::from("До {{ref:unclosed");
    for idx in 1..=40 {
        let _ = write!(&mut deep_unclosed, " @P{idx}");
    }
    deep_unclosed.push_str(" tail");
    let tail_pos = deep_unclosed.find("tail").ok_or("tail")?;
    check_widen(&deep_unclosed, 0..deep_unclosed.len(), Kind::Person);
    check_widen(&deep_unclosed, tail_pos..deep_unclosed.len(), Kind::Person);
    check_widen(&deep_unclosed, tail_pos..tail_pos, Kind::Person);
    Ok(())
}

#[test]
fn widen_handles_partial_overlap_split_utf8_and_inverted_clauses() -> Result<(), &'static str> {
    let partial_overlap = concat!("до {{", "ref:x[ООО:{{", "ref:org_0123abcd}}] после");
    let close_braces = partial_overlap.find("}}").ok_or("}}")? + 2;
    let open_bracket = partial_overlap.find('[').ok_or("[")?;
    for clause in [
        0..partial_overlap.len(),
        0..close_braces,
        open_bracket..partial_overlap.len(),
        close_braces..partial_overlap.len(),
    ] {
        check_widen(partial_overlap, clause, Kind::CommercialSecret);
    }

    let cyr = "Кириллица @P1 текст";
    check_widen(cyr, 1..cyr.len(), Kind::Person);
    check_widen(cyr, 0..cyr.len() - 1, Kind::Person);
    check_widen(cyr, inverted_range(12, 4), Kind::Person);
    let inside_lock = concat!("а {{", "ref:0123456789abcdef}} б");
    check_widen(inside_lock, inverted_range(16, 10), Kind::Person);
    Ok(())
}
