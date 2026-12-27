use broxy_ops::{DiffKind, DiffOutcome, diff_bytes, unified_diff};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

// Decoder written from the unified format: a nonempty range counts from one,
// an empty range counts preceding lines. Validate BOTH source and output cursors.
fn range(raw: &str, sign: char) -> Result<(usize, usize), String> {
    let raw = raw.strip_prefix(sign).ok_or("range sign")?;
    let (start, count) = raw.split_once(',').unwrap_or((raw, "1"));
    let start = start.parse::<usize>().map_err(|e| e.to_string())?;
    let count = count.parse::<usize>().map_err(|e| e.to_string())?;
    let index = start
        .checked_sub(usize::from(count != 0))
        .ok_or("line zero")?;
    Ok((index, count))
}

fn apply_unified_patch(original: &str, patch: &str) -> Result<String, String> {
    if patch.is_empty() {
        return Ok(original.into());
    }
    let old: Vec<_> = original.split_inclusive('\n').collect();
    let mut records = patch.split_inclusive('\n').peekable();
    if records.next() != Some("--- A\n") || records.next() != Some("+++ B\n") {
        return Err("file labels".into());
    }
    let mut result = String::new();
    let (mut i, mut j) = (0, 0);
    while let Some(header) = records.next() {
        let header = header
            .strip_prefix("@@ ")
            .and_then(|s| s.strip_suffix(" @@\n"))
            .ok_or("header")?;
        let (from, to) = header.split_once(' ').ok_or("two ranges")?;
        let (src, removed) = range(from, '-')?;
        let (dst, added) = range(to, '+')?;
        let gap = old.get(i..src).ok_or("source coordinate")?;
        if j + gap.len() != dst {
            return Err("destination coordinate".into());
        }
        for line in gap {
            result.push_str(line);
        }
        (i, j) = (src, dst);
        while records.peek().is_some_and(|s| !s.starts_with("@@ ")) {
            let line = records.next().ok_or("missing edit")?;
            let (sign, mut payload) = line.split_at_checked(1).ok_or("bad edit")?;
            if records
                .next_if_eq(&"\\ No newline at end of file\n")
                .is_some()
            {
                payload = payload.strip_suffix('\n').ok_or("newline marker")?;
            }
            if !matches!(sign, "-" | "+" | " ") {
                return Err("bad edit".into());
            }
            if sign != "+" {
                if old.get(i) != Some(&payload) {
                    return Err("mismatched source".into());
                }
                i += 1;
            }
            if sign != "-" {
                result.push_str(payload);
                j += 1;
            }
        }
        if (i - src, j - dst) != (removed, added) {
            return Err("hunk counts".into());
        }
    }
    for line in &old[i..] {
        result.push_str(line);
    }
    Ok(result)
}

fn lines() -> impl Strategy<Value = String> {
    let line = prop::sample::select(vec![
        "",
        "x",
        "y",
        "λ",
        "+",
        "@@ ",
        "\r",
        "\\ No newline at end of file",
    ]);
    (
        prop::collection::vec((line, any::<bool>()), 0..20),
        any::<bool>(),
    )
        .prop_map(|(rows, final_lf)| {
            let mut text = String::new();
            for (body, crlf) in rows {
                text.push_str(body);
                text.push_str(if crlf { "\r\n" } else { "\n" });
            }
            if !final_lf {
                text.pop();
            }
            text
        })
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: gate_cases(512), rng_seed: RngSeed::Fixed(0xd1ff), ..ProptestConfig::default() })]
    #[test]
    fn patch_round_trip(a in lines(), b in lines(), prefix in lines(), suffix in lines()) {
        let a = format!("{prefix}{a}{suffix}");
        let b = format!("{prefix}{b}{suffix}");
        let patch = unified_diff(&a, &b, "A", "B");
        prop_assert_eq!(patch.identical, a == b);
        prop_assert_eq!(apply_unified_patch(&a, &patch.unified).map_err(TestCaseError::fail)?, b.as_str());
        let outcome = diff_bytes(a.as_bytes(), b.as_bytes(), "A", "B");
        if a == b { prop_assert_eq!(outcome, DiffOutcome::Identical); }
        else { prop_assert_eq!(outcome, DiffOutcome::TextUnified(patch.unified)); }
    }

    #[test]
    fn every_byte_string_has_a_total_verdict(prefix in prop::collection::vec(any::<u8>(), 0..96),
        x in prop::collection::vec(any::<u8>(), 0..64), y in prop::collection::vec(any::<u8>(), 0..64)) {
        let mut a = prefix.clone(); a.extend(x);
        let mut b = prefix; b.extend(y);
        prop_assert_eq!(diff_bytes(&a, &a, "A", "B"), DiffOutcome::Identical);
        let actual = diff_bytes(&a, &b, "A", "B");
        if a == b { prop_assert_eq!(actual, DiffOutcome::Identical); }
        else if a.contains(&0) || b.contains(&0) || std::str::from_utf8(&a).is_err() || std::str::from_utf8(&b).is_err() {
            let first_diff = if let Some(i) = a.iter().zip(&b).position(|(x,y)| x != y) {
                let bit = (0u8..8).find(|k| (a[i] ^ b[i]) & (0x80 >> k) != 0).ok_or_else(|| TestCaseError::fail("missing bit"))?;
                DiffKind::Byte { byte_index: i, bit_in_byte: bit, global_bit: i * 8 + usize::from(bit) }
            } else { DiffKind::LengthOnly { common_prefix_bytes: a.len().min(b.len()) } };
            prop_assert_eq!(actual, DiffOutcome::BinaryDiffer { len_a:a.len(), len_b:b.len(), first_diff });
        } else {
            let DiffOutcome::TextUnified(text) = actual else { return Err(TestCaseError::fail("text expected")) };
            prop_assert_eq!(apply_unified_patch(std::str::from_utf8(&a)?, &text).map_err(TestCaseError::fail)?, std::str::from_utf8(&b)?);
        }
    }
}

#[test]
fn gnu_zero_context_corpus() {
    // Captured with GNU diff -U0 --label A --label B. GNU omits ",1";
    // both spellings denote one line. Compare every header and payload.
    for (a, b, gnu_body) in [
        ("", "y\n", "@@ -0,0 +1 @@\n+y\n"),
        ("x\n", "", "@@ -1 +0,0 @@\n-x\n"),
        ("x\nz\n", "x\ny\nz\n", "@@ -1,0 +2 @@\n+y\n"),
        ("x\ny\nz\n", "x\nz\n", "@@ -2 +1,0 @@\n-y\n"),
        ("z\n", "x\nz\n", "@@ -0,0 +1 @@\n+x\n"),
        ("x\nz\n", "z\n", "@@ -1 +0,0 @@\n-x\n"),
        (
            "x\n",
            "x\nz",
            "@@ -1,0 +2 @@\n+z\n\\ No newline at end of file\n",
        ),
        (
            "a\nb\nc\n",
            "x\nb\ny\n",
            "@@ -1 +1 @@\n-a\n+x\n@@ -3 +3 @@\n-c\n+y\n",
        ),
        (
            "a\r\nb",
            "a\nb\n",
            "@@ -1,2 +1,2 @@\n-a\r\n-b\n\\ No newline at end of file\n+a\n+b\n",
        ),
    ] {
        let patch = unified_diff(a, b, "A", "B").unified;
        let mut normalized = String::new();
        for row in patch
            .strip_prefix("--- A\n+++ B\n")
            .expect("labels")
            .split_inclusive('\n')
        {
            if row.starts_with("@@ ") {
                normalized.push_str(&row.replace(",1 ", " "));
            } else {
                normalized.push_str(row);
            }
        }
        assert_eq!(normalized, gnu_body);
        assert_eq!(apply_unified_patch(a, &patch).expect("apply"), b);
    }
}

#[test]
fn patch_decoder_rejects_false_coordinates_on_either_side() {
    for header in ["@@ -2,0 +2,1 @@", "@@ -1,0 +1,1 @@", "@@ -1,1 +2,1 @@"] {
        assert!(apply_unified_patch("x\nz\n", &format!("--- A\n+++ B\n{header}\n+y\n")).is_err());
    }
}

#[test]
fn deletion_breaks_lcs_ties_and_edit_budget_is_inclusive() -> Result<(), String> {
    let tie = unified_diff("a\nb\n", "b\na\n", "A", "B");
    assert_eq!(
        tie.unified,
        "--- A\n+++ B\n@@ -1,1 +0,0 @@\n-a\n@@ -2,0 +2,1 @@\n+a\n"
    );
    // Bounded linear-space Myers solves small edits across arbitrarily long files
    // instead of blowing up at the old 250,000-cell DP limit (500 lines).
    for lines in [499, 500, 501, 1_000, 10_000, 50_000] {
        let mut old = String::with_capacity(lines * 28);
        let mut new = String::with_capacity(lines * 28);
        for idx in 0..lines {
            let line = format!("record {idx:06} value alpha\n");
            old.push_str(&line);
            if idx == 0 {
                new.push_str("begin updated\n");
            } else if idx + 1 == lines {
                new.push_str("end updated\n");
            } else {
                new.push_str(&line);
            }
        }
        let patch = unified_diff(&old, &new, "A", "B");
        assert_eq!((patch.removed_lines, patch.added_lines), (2, 2));
        assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    }
    Ok(())
}

#[test]
fn binary_identity_and_first_difference_are_explicit() {
    assert_eq!(
        diff_bytes(b"\xff\0", b"\xff\0", "A", "B"),
        DiffOutcome::Identical
    );
    assert_eq!(
        diff_bytes(b"x\0", b"x\0y", "A", "B"),
        DiffOutcome::BinaryDiffer {
            len_a: 2,
            len_b: 3,
            first_diff: DiffKind::LengthOnly {
                common_prefix_bytes: 2
            }
        }
    );
    assert_eq!(
        diff_bytes(b"x\xff", b"x\xfe", "A", "B"),
        DiffOutcome::BinaryDiffer {
            len_a: 2,
            len_b: 2,
            first_diff: DiffKind::Byte {
                byte_index: 1,
                bit_in_byte: 7,
                global_bit: 15
            }
        }
    );
}

// A byte offset can fit usize even when the corresponding bit offset doesn't
// (on a 32-bit target this boundary is only 512 MiB).
#[test]
fn large_byte_offsets_keep_their_exact_global_bit() {
    let index = usize::MAX / 8 + 1;
    let comparison = broxy_ops::EqVerdict::Different {
        len_a: index + 1,
        len_b: index + 1,
        first_diff_byte: index,
        first_diff_bit: 7,
        byte_a: Some(0),
        byte_b: Some(1),
    };
    assert_eq!(
        comparison.diff_kind(),
        Some(DiffKind::WideByte {
            byte_index: index,
            bit_in_byte: 7,
            global_bit: u128::try_from(index).expect("usize fits") * 8 + 7,
        })
    );
}

#[test]
fn large_shift_repeat_and_trailing_newline_families_stay_minimal() -> Result<(), String> {
    const N: usize = 10_000;
    let base: Vec<String> = (0..N)
        .map(|idx| format!("record {idx:06} value alpha\n"))
        .collect();
    let old_base: String = base.concat();

    // shift: insert 1 line at top, drop 1 line at bottom -> exact D = 2 (1 delete, 1 insert).
    let mut shifted = String::with_capacity(old_base.len() + 16);
    shifted.push_str("first new\n");
    for line in base.iter().take(N - 1) {
        shifted.push_str(line);
    }
    let shift_patch = unified_diff(&old_base, &shifted, "A", "B");
    assert_eq!((shift_patch.removed_lines, shift_patch.added_lines), (1, 1));
    assert_eq!(
        apply_unified_patch(&old_base, &shift_patch.unified)?,
        shifted
    );

    // repeat: 10,000 identical lines with both edges replaced -> exact D = 4 (2, 2).
    let repeated_middle = "repeat value\n".repeat(N - 2);
    let old_repeat = format!("repeat value\n{repeated_middle}repeat value\n");
    let new_repeat = format!("begin updated\n{repeated_middle}end updated\n");
    let repeat_patch = unified_diff(&old_repeat, &new_repeat, "A", "B");
    assert_eq!(
        (repeat_patch.removed_lines, repeat_patch.added_lines),
        (2, 2)
    );
    assert_eq!(
        apply_unified_patch(&old_repeat, &repeat_patch.unified)?,
        new_repeat
    );

    // lf: 10,000 lines without trailing LF and edge replacements -> exact D = 4 (2, 2).
    let mut old_lf = old_base;
    old_lf.pop();
    let mut new_lf = String::with_capacity(old_lf.len());
    new_lf.push_str("begin updated\n");
    for line in base.iter().skip(1).take(N - 2) {
        new_lf.push_str(line);
    }
    new_lf.push_str("end updated");
    let lf_patch = unified_diff(&old_lf, &new_lf, "A", "B");
    assert_eq!((lf_patch.removed_lines, lf_patch.added_lines), (2, 2));
    assert!(lf_patch.unified.contains("\\ No newline at end of file\n"));
    assert_eq!(apply_unified_patch(&old_lf, &lf_patch.unified)?, new_lf);

    Ok(())
}

#[test]
fn dense_mismatch_falls_back_safely_with_exact_round_trip() -> Result<(), String> {
    const N: usize = 10_000;
    let mut old = String::with_capacity(N * 28);
    let mut new = String::with_capacity(N * 28);
    for idx in 0..N {
        old.push_str(&format!("record {idx:06} value alpha\n"));
        new.push_str(&format!("record {idx:06} value bravo\n"));
    }
    let patch = unified_diff(&old, &new, "A", "B");
    assert_eq!((patch.removed_lines, patch.added_lines), (N, N));
    assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    Ok(())
}

#[test]
fn myers_edit_distance_budget_boundary_is_exact() -> Result<(), String> {
    const MYERS_MAX_D: usize = 2_048;
    const SHARED: usize = 100;

    let build = |old_head: usize, new_head: usize, old_tail: usize, new_tail: usize| {
        let mut old = String::new();
        let mut new = String::new();
        for idx in 0..old_head {
            old.push_str(&format!("old-head-{idx}\n"));
        }
        for idx in 0..new_head {
            new.push_str(&format!("new-head-{idx}\n"));
        }
        for idx in 0..SHARED {
            let line = format!("shared-{idx}\n");
            old.push_str(&line);
            new.push_str(&line);
        }
        for idx in 0..old_tail {
            old.push_str(&format!("old-tail-{idx}\n"));
        }
        for idx in 0..new_tail {
            new.push_str(&format!("new-tail-{idx}\n"));
        }
        (old, new)
    };

    // Even exact boundary: D = 2048 == MYERS_MAX_D keeps the 100 shared middle lines.
    let (old_eq, new_eq) = build(512, 512, 512, 512);
    let eq_patch = unified_diff(&old_eq, &new_eq, "A", "B");
    assert_eq!(eq_patch.removed_lines + eq_patch.added_lines, MYERS_MAX_D);
    assert_eq!((eq_patch.removed_lines, eq_patch.added_lines), (1_024, 1_024));
    assert_eq!(apply_unified_patch(&old_eq, &eq_patch.unified)?, new_eq);

    // Even over budget: D = 2050 == MYERS_MAX_D + 2 falls back to whole-range replacement.
    let (old_over, new_over) = build(513, 513, 512, 512);
    let over_patch = unified_diff(&old_over, &new_over, "A", "B");
    assert_eq!(
        (over_patch.removed_lines, over_patch.added_lines),
        (1_025 + SHARED, 1_025 + SHARED)
    );
    assert_eq!(
        apply_unified_patch(&old_over, &over_patch.unified)?,
        new_over
    );

    // Odd exact boundary: D = 2047 (<= MAX_D) stays minimal; D = 2049 (> MAX_D) falls back.
    let (old_odd_ok, new_odd_ok) = build(512, 512, 512, 511);
    let odd_ok_patch = unified_diff(&old_odd_ok, &new_odd_ok, "A", "B");
    assert_eq!(
        (odd_ok_patch.removed_lines, odd_ok_patch.added_lines),
        (1_024, 1_023)
    );
    assert_eq!(
        apply_unified_patch(&old_odd_ok, &odd_ok_patch.unified)?,
        new_odd_ok
    );

    let (old_odd_over, new_odd_over) = build(514, 512, 512, 511);
    let odd_over_patch = unified_diff(&old_odd_over, &new_odd_over, "A", "B");
    assert_eq!(
        (odd_over_patch.removed_lines, odd_over_patch.added_lines),
        (1_026 + SHARED, 1_023 + SHARED)
    );
    assert_eq!(
        apply_unified_patch(&old_odd_over, &odd_over_patch.unified)?,
        new_odd_over
    );

    // Extreme length delta boundary: |n - m| == MAX_D keeps the single matching line,
    // while |n - m| == MAX_D + 1 triggers immediate fallback.
    let mut old_skew_ok = String::new();
    for idx in 0..1_024 {
        old_skew_ok.push_str(&format!("before-{idx}\n"));
    }
    old_skew_ok.push_str("anchor\n");
    for idx in 0..1_024 {
        old_skew_ok.push_str(&format!("after-{idx}\n"));
    }
    let skew_ok = unified_diff(&old_skew_ok, "anchor\n", "A", "B");
    assert_eq!((skew_ok.removed_lines, skew_ok.added_lines), (MYERS_MAX_D, 0));
    assert_eq!(apply_unified_patch(&old_skew_ok, &skew_ok.unified)?, "anchor\n");

    let old_skew_over = format!("extra\n{old_skew_ok}");
    let skew_over = unified_diff(&old_skew_over, "anchor\n", "A", "B");
    assert_eq!(
        (skew_over.removed_lines, skew_over.added_lines),
        (MYERS_MAX_D + 2, 1)
    );
    assert_eq!(
        apply_unified_patch(&old_skew_over, &skew_over.unified)?,
        "anchor\n"
    );

    Ok(())
}

fn reference_min_edit_distance(old: &[&str], new: &[&str]) -> usize {
    let mut dp = vec![0usize; new.len() + 1];
    for a in old {
        let mut prev_diag = 0usize;
        for (j, b) in new.iter().enumerate() {
            let saved = dp[j + 1];
            dp[j + 1] = if a == b {
                prev_diag + 1
            } else {
                dp[j + 1].max(dp[j])
            };
            prev_diag = saved;
        }
    }
    let lcs = dp[new.len()];
    old.len() + new.len() - 2 * lcs
}

#[test]
fn small_corpus_matches_reference_lcs_optimality() -> Result<(), String> {
    let cases = [
        ("", ""),
        ("", "\n"),
        ("\n", ""),
        ("a", "a\n"),
        ("a\n", "a"),
        ("a\nb\n", "b\na\n"),
        ("a\nb\nc\n", "c\nb\na\n"),
        ("x\na\nb\n", "b\na\n"),
        ("a\na\na\n", "b\na\na\nc\n"),
        ("a\nb\na\nb\na\n", "b\na\nb\na\nb\n"),
        ("a\nc\na\np\n", "z\na\nq\n"),
        ("\n\na\n\n", "\na\n\n\n"),
        ("a\nb\nc", "b\nc\nd"),
        ("a\na\nb\na\n", "a\nb\nb\na"),
    ];
    for (old, new) in cases {
        let old_lines: Vec<_> = old.split_inclusive('\n').collect();
        let new_lines: Vec<_> = new.split_inclusive('\n').collect();
        let expected_d = reference_min_edit_distance(&old_lines, &new_lines);
        let patch = unified_diff(old, new, "A", "B");
        assert_eq!(
            patch.removed_lines + patch.added_lines,
            expected_d,
            "non-optimal diff for {old:?} -> {new:?}: {}",
            patch.unified
        );
        assert_eq!(apply_unified_patch(old, &patch.unified)?, new);
    }

    // Deterministic sweep across short repetitive and shifted line sequences.
    let alphabet = ["a\n", "b\n", "c\n", "\n"];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_usize = |bound: usize| -> usize {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        usize::try_from((state >> 33) % u64::try_from(bound).expect("bound fits u64"))
            .expect("index fits usize")
    };
    for _ in 0..400 {
        let len_a = next_usize(18);
        let len_b = next_usize(18);
        let mut old = String::new();
        let mut new = String::new();
        for _ in 0..len_a {
            old.push_str(alphabet[next_usize(alphabet.len())]);
        }
        for _ in 0..len_b {
            new.push_str(alphabet[next_usize(alphabet.len())]);
        }
        if next_usize(4) == 0 && !old.is_empty() {
            old.pop();
        }
        if next_usize(4) == 0 && !new.is_empty() {
            new.pop();
        }
        let old_lines: Vec<_> = old.split_inclusive('\n').collect();
        let new_lines: Vec<_> = new.split_inclusive('\n').collect();
        let expected_d = reference_min_edit_distance(&old_lines, &new_lines);
        let patch = unified_diff(&old, &new, "A", "B");
        assert_eq!(patch.identical, old == new);
        assert_eq!(
            patch.removed_lines + patch.added_lines,
            expected_d,
            "non-optimal diff for {old:?} -> {new:?}"
        );
        assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    }
    Ok(())
}

#[test]
fn multiset_lower_bound_handles_dense_and_repeat_boundaries() -> Result<(), String> {
    const MYERS_MAX_D: usize = 2_048;

    // 1. Dense mismatches: symmetric 50k and asymmetric (|n - m| = 500 <= MAX_D)
    // must hit the multiset lower bound and round-trip cleanly.
    for (n, m) in [(10_000usize, 10_500usize), (50_000, 50_000)] {
        let mut old = String::with_capacity(n * 28);
        let mut new = String::with_capacity(m * 28);
        for idx in 0..n {
            old.push_str(&format!("record {idx:06} value alpha\n"));
        }
        for idx in 0..m {
            new.push_str(&format!("record {idx:06} value bravo\n"));
        }
        let patch = unified_diff(&old, &new, "A", "B");
        assert_eq!((patch.removed_lines, patch.added_lines), (n, m));
        assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    }

    let build_with_repeats = |old_head: usize,
                              old_dups: usize,
                              old_tail: usize,
                              new_head: usize,
                              new_dups: usize,
                              new_tail: usize| {
        let mut old = String::new();
        let mut new = String::new();
        for idx in 0..old_head {
            old.push_str(&format!("oh-{idx}\n"));
        }
        for _ in 0..old_dups {
            old.push_str("dup\n");
        }
        for idx in 0..old_tail {
            old.push_str(&format!("ot-{idx}\n"));
        }
        for idx in 0..new_head {
            new.push_str(&format!("nh-{idx}\n"));
        }
        for _ in 0..new_dups {
            new.push_str("dup\n");
        }
        for idx in 0..new_tail {
            new.push_str(&format!("nt-{idx}\n"));
        }
        (old, new)
    };

    // 2. Exact multiset boundary with repeats: max_lcs = min(10, 10) = 10,
    // n + m - 2 * max_lcs = 1034 + 1034 - 20 = 2048 == MAX_D -> enters Myers and keeps all 10.
    let (old_eq, new_eq) = build_with_repeats(512, 10, 512, 512, 10, 512);
    let eq_patch = unified_diff(&old_eq, &new_eq, "A", "B");
    assert_eq!(eq_patch.removed_lines + eq_patch.added_lines, MYERS_MAX_D);
    assert_eq!(
        (eq_patch.removed_lines, eq_patch.added_lines),
        (1_024, 1_024)
    );
    assert_eq!(apply_unified_patch(&old_eq, &eq_patch.unified)?, new_eq);

    // 3. Surplus repeats in `new`: max_lcs = min(10, 12) = 10,
    // n + m - 2 * max_lcs = 1034 + 1036 - 20 = 2050 == MAX_D + 2 -> instant fallback.
    let (old_surplus_new, new_surplus_new) = build_with_repeats(512, 10, 512, 512, 12, 512);
    let surplus_new_patch = unified_diff(&old_surplus_new, &new_surplus_new, "A", "B");
    assert_eq!(
        (
            surplus_new_patch.removed_lines,
            surplus_new_patch.added_lines
        ),
        (1_034, 1_036)
    );
    assert_eq!(
        apply_unified_patch(&old_surplus_new, &surplus_new_patch.unified)?,
        new_surplus_new
    );

    // 4. Surplus repeats in `old`: max_lcs = min(12, 10) = 10,
    // n + m - 2 * max_lcs = 1036 + 1034 - 20 = 2050 == MAX_D + 2 -> instant fallback.
    let (old_surplus_old, new_surplus_old) = build_with_repeats(512, 12, 512, 512, 10, 512);
    let surplus_old_patch = unified_diff(&old_surplus_old, &new_surplus_old, "A", "B");
    assert_eq!(
        (
            surplus_old_patch.removed_lines,
            surplus_old_patch.added_lines
        ),
        (1_036, 1_034)
    );
    assert_eq!(
        apply_unified_patch(&old_surplus_old, &surplus_old_patch.unified)?,
        new_surplus_old
    );

    // 5. Extreme 1-to-many multiplicity: max_lcs = min(1, 1025) = 1.
    // D = 2048 == MAX_D keeps the single shared line; D = 2050 == MAX_D + 2 falls back.
    let (old_one_ok, new_one_ok) = build_with_repeats(512, 1, 512, 0, 1_025, 0);
    let one_ok_patch = unified_diff(&old_one_ok, &new_one_ok, "A", "B");
    assert_eq!(
        (one_ok_patch.removed_lines, one_ok_patch.added_lines),
        (1_024, 1_024)
    );
    assert_eq!(
        apply_unified_patch(&old_one_ok, &one_ok_patch.unified)?,
        new_one_ok
    );

    let (old_one_over, new_one_over) = build_with_repeats(513, 1, 512, 0, 1_026, 0);
    let one_over_patch = unified_diff(&old_one_over, &new_one_over, "A", "B");
    assert_eq!(
        (one_over_patch.removed_lines, one_over_patch.added_lines),
        (1_026, 1_026)
    );
    assert_eq!(
        apply_unified_patch(&old_one_over, &one_over_patch.unified)?,
        new_one_over
    );

    // 6. Same multiset with transposed blocks: lower bound is 2048 == MAX_D (enters Myers),
    // but true LCS is 60 (D = 2168 > MAX_D), so Myers safely falls back.
    let mut old_rev = String::new();
    let mut new_rev = String::new();
    for idx in 0..512 {
        old_rev.push_str(&format!("rh-o-{idx}\n"));
        new_rev.push_str(&format!("rh-n-{idx}\n"));
    }
    for _ in 0..60 {
        old_rev.push_str("block-p\n");
        new_rev.push_str("block-q\n");
    }
    for _ in 0..60 {
        old_rev.push_str("block-q\n");
        new_rev.push_str("block-p\n");
    }
    for idx in 0..512 {
        old_rev.push_str(&format!("rt-o-{idx}\n"));
        new_rev.push_str(&format!("rt-n-{idx}\n"));
    }
    let rev_patch = unified_diff(&old_rev, &new_rev, "A", "B");
    assert_eq!(
        (rev_patch.removed_lines, rev_patch.added_lines),
        (1_144, 1_144)
    );
    assert_eq!(apply_unified_patch(&old_rev, &rev_patch.unified)?, new_rev);

    Ok(())
}

#[test]
fn interned_myers_matches_reference_optimality_with_surplus_repeats() -> Result<(), String> {
    // Regression guard: when `new` contains a matching line MORE times than `old`,
    // occurrences after `remaining` hits 0 MUST still receive the line's `OldLineId`
    // (not `NO_MATCH`), otherwise alignment with the later occurrence is lost.
    // Here n + m = 123 > 64 and D = 41 > 8, forcing the interned Myers path.
    let mut old = String::new();
    let mut new = String::new();
    for idx in 0..10 {
        old.push_str(&format!("old-pre-{idx}\n"));
        new.push_str(&format!("new-pre-{idx}\n"));
    }
    new.push_str("target\n");
    for idx in 0..40 {
        let mid = format!("mid-{idx}\n");
        old.push_str(&mid);
        new.push_str(&mid);
    }
    old.push_str("target\n");
    new.push_str("target\n");
    for idx in 0..10 {
        old.push_str(&format!("old-post-{idx}\n"));
        new.push_str(&format!("new-post-{idx}\n"));
    }
    let patch = unified_diff(&old, &new, "A", "B");
    assert_eq!((patch.removed_lines, patch.added_lines), (20, 21));
    assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);

    // Deterministic sweep across medium sequences (n + m > 64, D > 8) mixing repeated
    // shared lines and `new`-only lines (`NO_MATCH`) to verify exact LCS optimality.
    let alphabet = ["a\n", "b\n", "c\n", "d\n", "e\n"];
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    let mut next_usize = |bound: usize| -> usize {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        usize::try_from((state >> 33) % u64::try_from(bound).expect("bound fits u64"))
            .expect("index fits usize")
    };
    for case in 0..60 {
        let len_a = 36 + next_usize(28);
        let len_b = 36 + next_usize(28);
        let mut old_seq = String::new();
        let mut new_seq = String::new();
        for i in 0..len_a {
            if next_usize(6) == 0 {
                old_seq.push_str(&format!("only-old-{case}-{i}\n"));
            } else {
                old_seq.push_str(alphabet[next_usize(alphabet.len())]);
            }
        }
        for j in 0..len_b {
            if next_usize(5) == 0 {
                new_seq.push_str(&format!("only-new-{case}-{j}\n"));
            } else {
                new_seq.push_str(alphabet[next_usize(alphabet.len())]);
            }
        }
        let old_lines: Vec<_> = old_seq.split_inclusive('\n').collect();
        let new_lines: Vec<_> = new_seq.split_inclusive('\n').collect();
        let expected_d = reference_min_edit_distance(&old_lines, &new_lines);
        let got = unified_diff(&old_seq, &new_seq, "A", "B");
        assert_eq!(
            got.removed_lines + got.added_lines,
            expected_d,
            "non-optimal interned diff on case {case}"
        );
        assert_eq!(apply_unified_patch(&old_seq, &got.unified)?, new_seq);
    }
    Ok(())
}

#[test]
fn histogram_precheck_preserves_long_line_and_partial_dense_parity() -> Result<(), String> {
    const MYERS_MAX_D: usize = 2_048;

    // 1. 50k partial dense (1,500 changed at top + 47,000 shared + 1,500 changed at bottom):
    // D = 6,000 > MAX_D with zero common prefix/suffix -> safe fallback and exact round-trip.
    const N: usize = 50_000;
    let mut old_50k = String::with_capacity(N * 28);
    let mut new_50k = String::with_capacity(N * 28);
    for idx in 0..N {
        let base = format!("record {idx:06} value alpha\n");
        old_50k.push_str(&base);
        if !(1_500..N - 1_500).contains(&idx) {
            new_50k.push_str(&format!("record {idx:06} value bravo\n"));
        } else {
            new_50k.push_str(&base);
        }
    }
    let partial_patch = unified_diff(&old_50k, &new_50k, "A", "B");
    assert_eq!(
        (partial_patch.removed_lines, partial_patch.added_lines),
        (N, N)
    );
    assert_eq!(
        apply_unified_patch(&old_50k, &partial_patch.unified)?,
        new_50k
    );

    // 2. Long lines (> 80 bytes) with identical 32-byte prefix and 32-byte suffix,
    // differing only in the middle, right at D = 2048 vs D = 2050.
    let pre = "P".repeat(32);
    let suf = "S".repeat(32);
    let build_long = |head_extra: usize| {
        let mut old = String::new();
        let mut new = String::new();
        for idx in 0..(512 + head_extra) {
            old.push_str(&format!("{pre}-old-head-{idx:04}-{suf}\n"));
            new.push_str(&format!("{pre}-new-head-{idx:04}-{suf}\n"));
        }
        for idx in 0..100 {
            let shared = format!("{pre}-shared---{idx:04}-{suf}\n");
            old.push_str(&shared);
            new.push_str(&shared);
        }
        for idx in 0..512 {
            old.push_str(&format!("{pre}-old-tail-{idx:04}-{suf}\n"));
            new.push_str(&format!("{pre}-new-tail-{idx:04}-{suf}\n"));
        }
        (old, new)
    };

    let (old_ok, new_ok) = build_long(0);
    let ok_patch = unified_diff(&old_ok, &new_ok, "A", "B");
    assert_eq!(ok_patch.removed_lines + ok_patch.added_lines, MYERS_MAX_D);
    assert_eq!(
        (ok_patch.removed_lines, ok_patch.added_lines),
        (1_024, 1_024)
    );
    assert_eq!(apply_unified_patch(&old_ok, &ok_patch.unified)?, new_ok);

    let (old_over, new_over) = build_long(1);
    let over_patch = unified_diff(&old_over, &new_over, "A", "B");
    assert_eq!(
        (over_patch.removed_lines, over_patch.added_lines),
        (1_125, 1_125)
    );
    assert_eq!(
        apply_unified_patch(&old_over, &over_patch.unified)?,
        new_over
    );
    Ok(())
}

#[test]
fn sparse20_sparse30_columns_and_long_prefix_preserve_exact_parity() -> Result<(), String> {
    const N: usize = 50_000;

    // 1. 50000_sparse20 (D = 40) and 50000_sparse30 (D = 60): minimal compact patches
    // solved directly via Stage 3 without HashMap interning.
    for edits in [20usize, 30] {
        let mut old = String::with_capacity(N * 52);
        let mut new = String::with_capacity(N * 52);
        let step = (N - 1) / (edits - 1);
        let mut targets = Vec::with_capacity(edits);
        for k in 0..edits {
            targets.push(if k + 1 == edits { N - 1 } else { k * step });
        }
        let mut next_target = 0usize;
        for idx in 0..N {
            let base = format!("line {idx:06} payload steady state record alpha\n");
            old.push_str(&base);
            if targets.get(next_target) == Some(&idx) {
                new.push_str(&format!("line {idx:06} payload EDITED state record bravo\n"));
                next_target += 1;
            } else {
                new.push_str(&base);
            }
        }
        let patch = unified_diff(&old, &new, "A", "B");
        assert_eq!((patch.removed_lines, patch.added_lines), (edits, edits));
        assert!(patch.unified.len() < 8_192);
        assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    }

    // 2. 50000_columns (~90 B lines, only middle field `005 status` -> `007 status` changed):
    // full-line histogram rejects before HashMap with exact whole-range fallback round-trip.
    let mut old_cols = String::with_capacity(N * 92);
    let mut new_cols = String::with_capacity(N * 92);
    for idx in 0..N {
        old_cols.push_str(&format!(
            "row={idx:06} | col1=alpha_0000000000 | col2=005 status | col3=tail_0000000000000000000000\n"
        ));
        new_cols.push_str(&format!(
            "row={idx:06} | col1=alpha_0000000000 | col2=007 status | col3=tail_0000000000000000000000\n"
        ));
    }
    let col_patch = unified_diff(&old_cols, &new_cols, "A", "B");
    assert_eq!((col_patch.removed_lines, col_patch.added_lines), (N, N));
    assert_eq!(apply_unified_patch(&old_cols, &col_patch.unified)?, new_cols);

    // 3. Long 200 B lines sharing a 180 B prefix across DIRECT_SPARSE_BUDGET boundary
    // (32 edits => D = 64 in Stage 3; 33 edits => D = 66 in Stage 4 interned Myers).
    let shared_prefix = "x".repeat(180);
    for edits in [32usize, 33] {
        const M: usize = 5_000;
        let mut old = String::with_capacity(M * 202);
        let mut new = String::with_capacity(M * 202);
        let step = (M - 1) / (edits - 1);
        let mut targets = Vec::with_capacity(edits);
        for k in 0..edits {
            targets.push(if k + 1 == edits { M - 1 } else { k * step });
        }
        let mut next_target = 0usize;
        for idx in 0..M {
            let base = format!("{shared_prefix}-{idx:06}-tail-alpha\n");
            old.push_str(&base);
            if targets.get(next_target) == Some(&idx) {
                new.push_str(&format!("{shared_prefix}-{idx:06}-tail-bravo\n"));
                next_target += 1;
            } else {
                new.push_str(&base);
            }
        }
        let patch = unified_diff(&old, &new, "A", "B");
        assert_eq!((patch.removed_lines, patch.added_lines), (edits, edits));
        assert_eq!(apply_unified_patch(&old, &patch.unified)?, new);
    }

    // 4. Stage 4 (D = 101 > DIRECT_SPARSE_BUDGET = 64) surplus-repeat regression guard:
    // verifies `remaining == 0` still maps later occurrences of `"target\n"` to `Some(id)`.
    let mut old_s4 = String::new();
    let mut new_s4 = String::new();
    for idx in 0..30 {
        old_s4.push_str(&format!("old-pre-{idx}\n"));
        new_s4.push_str(&format!("new-pre-{idx}\n"));
    }
    new_s4.push_str("target\n");
    for idx in 0..40 {
        let mid = format!("mid-{idx}\n");
        old_s4.push_str(&mid);
        new_s4.push_str(&mid);
    }
    old_s4.push_str("target\n");
    new_s4.push_str("target\n");
    for idx in 0..20 {
        old_s4.push_str(&format!("old-post-{idx}\n"));
        new_s4.push_str(&format!("new-post-{idx}\n"));
    }
    let s4_patch = unified_diff(&old_s4, &new_s4, "A", "B");
    assert_eq!((s4_patch.removed_lines, s4_patch.added_lines), (50, 51));
    assert_eq!(apply_unified_patch(&old_s4, &s4_patch.unified)?, new_s4);
    Ok(())
}

#[test]
fn mid_line_alpha_bravo_and_probe_offset_edge_cases_round_trip() -> Result<(), String> {
    // 1. 50,000 ~180 B lines with `alpha -> bravo` in the middle of each line:
    // exercises probe_offset-guided histogram + single-reserve hunks formatting.
    const N: usize = 50_000;
    let pre = "p".repeat(80);
    let suf = "s".repeat(80);
    let mut old_mid = String::with_capacity(N * 180);
    let mut new_mid = String::with_capacity(N * 180);
    for idx in 0..N {
        old_mid.push_str(&format!("{idx:06}-{pre}-alpha-{suf}\n"));
        new_mid.push_str(&format!("{idx:06}-{pre}-bravo-{suf}\n"));
    }
    let mid_patch = unified_diff(&old_mid, &new_mid, "A", "B");
    assert_eq!((mid_patch.removed_lines, mid_patch.added_lines), (N, N));
    assert_eq!(apply_unified_patch(&old_mid, &mid_patch.unified)?, new_mid);

    // 2. Prefix / length-cutoff edge case (old is strict prefix of new's first line).
    let pref_patch = unified_diff("prefix", "prefix-extended\nsecond\n", "A", "B");
    assert_eq!((pref_patch.removed_lines, pref_patch.added_lines), (1, 2));
    assert_eq!(
        apply_unified_patch("prefix", &pref_patch.unified)?,
        "prefix-extended\nsecond\n"
    );

    // 3. Mixed line lengths (< 8 B short lines + medium + > 80 B lines) where line 0
    // differs by length, plus no trailing LF on both files.
    const M: usize = 3_000;
    let mut old_mix = String::new();
    let mut new_mix = String::new();
    old_mix.push_str("hdr\n");
    new_mix.push_str("hdr-extended-payload-beyond-thirty-two-bytes-segment\n");
    for idx in 1..M {
        if idx % 3 == 0 {
            old_mix.push_str(&format!("o{idx}\n"));
            new_mix.push_str(&format!("n{idx}\n"));
        } else if idx % 3 == 1 {
            old_mix.push_str(&format!("s{idx:04}\n"));
            new_mix.push_str(&format!("t{idx:04}\n"));
        } else {
            old_mix.push_str(&format!("{idx:05}-{pre}-old-val\n"));
            new_mix.push_str(&format!("{idx:05}-{pre}-new-val\n"));
        }
    }
    old_mix.pop();
    new_mix.pop();
    let mix_patch = unified_diff(&old_mix, &new_mix, "A", "B");
    assert_eq!((mix_patch.removed_lines, mix_patch.added_lines), (M, M));
    assert_eq!(apply_unified_patch(&old_mix, &mix_patch.unified)?, new_mix);

    // 4. Multi-byte UTF-8 lines where line 0 differs mid-codepoint ('а' 0xd0 0xb0 vs 'б' 0xd0 0xb1)
    // mixed with short (< 8 B) UTF-8 lines: probe_offset operates on bytes so UTF-8 never panics.
    let mut old_utf8 = String::new();
    let mut new_utf8 = String::new();
    for idx in 0..M {
        if idx > 0 && idx % 10 == 0 {
            old_utf8.push_str("а\n");
            new_utf8.push_str("я\n");
        } else {
            old_utf8.push_str(&format!(
                "{idx:05}-строка-префикс-данных-статус-а-хвост-записи-длинный\n"
            ));
            new_utf8.push_str(&format!(
                "{idx:05}-строка-префикс-данных-статус-б-хвост-записи-длинный\n"
            ));
        }
    }
    let utf8_patch = unified_diff(&old_utf8, &new_utf8, "A", "B");
    assert_eq!((utf8_patch.removed_lines, utf8_patch.added_lines), (M, M));
    assert_eq!(
        apply_unified_patch(&old_utf8, &utf8_patch.unified)?,
        new_utf8
    );
    Ok(())
}
