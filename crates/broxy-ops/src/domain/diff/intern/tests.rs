use super::*;

fn exact_multiset_lb(old: &[&str], new: &[&str]) -> usize {
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(old.len());
    for &line in old {
        *counts.entry(line).or_insert(0) += 1;
    }
    let mut max_lcs: usize = 0;
    for &line in new {
        if let Some(rem) = counts.get_mut(line)
            && *rem > 0
        {
            *rem -= 1;
            max_lcs += 1;
        }
    }
    multiset_lower_bound(old.len(), new.len(), max_lcs)
}

fn reference_edit_distance(old: &[&str], new: &[&str]) -> usize {
    let mut dp = vec![0usize; new.len() + 1];
    for &a in old {
        let mut prev_diag = 0usize;
        for (j, &b) in new.iter().enumerate() {
            let saved = dp.get(j + 1).copied().unwrap_or(0);
            let left = dp.get(j).copied().unwrap_or(0);
            let next = if a == b {
                prev_diag + 1
            } else {
                saved.max(left)
            };
            if let Some(cell) = dp.get_mut(j + 1) {
                *cell = next;
            }
            prev_diag = saved;
        }
    }
    let lcs = dp.get(new.len()).copied().unwrap_or(0);
    multiset_lower_bound(old.len(), new.len(), lcs)
}

fn make_pool() -> Vec<String> {
    let mut pool: Vec<String> = vec![
        String::new(),
        "\n".into(),
        "a\n".into(),
        "dup\n".into(),
        "0123456\n".into(),
        "01234567\n".into(),
        "0123456789abcdef\n".into(),
        "record 000001 value alpha\n".into(),
        "record 000001 value bravo\n".into(),
        "record 010001 value alpha\n".into(),
        "record 000001 value alpha\r\n".into(),
    ];
    let pre = "p".repeat(32);
    let suf = "s".repeat(32);
    for tag in ["mid-A", "mid-B", "mid-C", "mid-D"] {
        pool.push(format!("{pre}{tag}{suf}\n"));
    }
    pool
}

#[test]
fn histogram_precheck_is_sound_across_diverse_pairs() {
    let pool = make_pool();
    let mut state: u64 = 0x243f_6a88_85a3_08d3;
    let mut next_usize = |bound: usize| -> usize {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let [b0, b1, ..] = (state >> 33).to_le_bytes();
        usize::from(u16::from_le_bytes([b0, b1])) % bound
    };
    for case in 0..120usize {
        let len_a = next_usize(48);
        let len_b = next_usize(48);
        let mut old_owned = Vec::with_capacity(len_a);
        let mut new_owned = Vec::with_capacity(len_b);
        for i in 0..len_a {
            let line = if next_usize(4) == 0 {
                format!("u-old-{case}-{i:04}-payload-tail\n")
            } else {
                pool.get(next_usize(pool.len()))
                    .cloned()
                    .unwrap_or_default()
            };
            old_owned.push(line);
        }
        for j in 0..len_b {
            let line = if next_usize(4) == 0 {
                format!("u-new-{case}-{j:04}-payload-tail\n")
            } else {
                pool.get(next_usize(pool.len()))
                    .cloned()
                    .unwrap_or_default()
            };
            new_owned.push(line);
        }
        let old: Vec<&str> = old_owned.iter().map(String::as_str).collect();
        let new: Vec<&str> = new_owned.iter().map(String::as_str).collect();
        let lb = exact_multiset_lb(&old, &new);
        let d_exact = reference_edit_distance(&old, &new);
        assert!(lb <= d_exact);
        for budget in [
            0,
            lb.saturating_sub(1),
            lb,
            d_exact.saturating_sub(1),
            d_exact,
        ] {
            let med = histogram_l1_exceeds::<BUCKETS_MEDIUM>(&old, &new, budget);
            let big = histogram_l1_exceeds::<BUCKETS_LARGE>(&old, &new, budget);
            let pre = histogram_exceeds_budget(&old, &new, budget);
            if med || big || pre {
                assert!(lb > budget, "false positive vs multiset lb on case {case}");
                assert!(d_exact > budget, "false positive vs D_exact on case {case}");
                assert!(matches!(
                    intern_lines(&old, &new, budget),
                    InternPlan::ExceedsBudget
                ));
            }
        }
    }
}

#[test]
fn histogram_precheck_cuts_off_50k_dense_before_hashmap() {
    const N: usize = 50_000;
    const BUDGET: usize = 2_048;
    let old_dense: Vec<String> = (0..N)
        .map(|i| format!("record {i:06} value alpha\n"))
        .collect();
    let new_dense: Vec<String> = (0..N)
        .map(|i| format!("record {i:06} value bravo\n"))
        .collect();
    let old_refs: Vec<&str> = old_dense.iter().map(String::as_str).collect();
    let new_refs: Vec<&str> = new_dense.iter().map(String::as_str).collect();

    assert!(histogram_exceeds_budget(&old_refs, &new_refs, BUDGET));
    assert!(matches!(
        intern_lines(&old_refs, &new_refs, BUDGET),
        InternPlan::ExceedsBudget
    ));
    assert!(
        old_refs
            .get(..10_000)
            .zip(new_refs.get(..10_000))
            .is_some_and(|(o, n)| histogram_exceeds_budget(o, n, BUDGET))
    );

    // Partial dense (47k identical + 3k replaced => D = 6000 > 2048) also cuts off pre-HashMap.
    let mut partial = old_dense.clone();
    for slot in partial.iter_mut().take(1_500) {
        slot.push('!');
    }
    for slot in partial.iter_mut().skip(N - 1_500) {
        slot.push('!');
    }
    let partial_refs: Vec<&str> = partial.iter().map(String::as_str).collect();
    assert!(histogram_exceeds_budget(&old_refs, &partial_refs, BUDGET));

    // Exact boundary (D = 2048 <= 2048) must never trigger false cutoff.
    let mut boundary_old: Vec<String> = (0..512).map(|i| format!("oh-{i}\n")).collect();
    boundary_old.extend((0..100).map(|i| format!("sh-{i}\n")));
    boundary_old.extend((0..512).map(|i| format!("ot-{i}\n")));
    let mut boundary_new: Vec<String> = (0..512).map(|i| format!("nh-{i}\n")).collect();
    boundary_new.extend((0..100).map(|i| format!("sh-{i}\n")));
    boundary_new.extend((0..512).map(|i| format!("nt-{i}\n")));
    let bo_refs: Vec<&str> = boundary_old.iter().map(String::as_str).collect();
    let bn_refs: Vec<&str> = boundary_new.iter().map(String::as_str).collect();
    assert!(!histogram_exceeds_budget(&bo_refs, &bn_refs, BUDGET));

    // Sparse 50k edges (D = 4 <= 2048) must never trigger false cutoff.
    let mut edges_refs = old_refs.clone();
    if let Some(first) = edges_refs.first_mut() {
        *first = "begin updated\n";
    }
    if let Some(last) = edges_refs.last_mut() {
        *last = "end updated\n";
    }
    assert!(!histogram_exceeds_budget(&old_refs, &edges_refs, BUDGET));
}

#[test]
fn full_line_histogram_catches_single_byte_edits_at_all_positions() -> Result<(), String> {
    const BUDGET: usize = 2_048;
    const LINES: usize = 3_000;

    for len in [16usize, 90, 512, 2_048] {
        let positions = [0, len / 4, len / 2, (3 * len) / 4, len - 2];
        for pos in positions {
            let mut old_lines = Vec::with_capacity(LINES);
            let mut new_lines = Vec::with_capacity(LINES);
            for i in 0..LINES {
                let mut buf = vec![b'x'; len];
                let tag = format!("{i:06}");
                let tag_bytes = tag.as_bytes();
                let tag_start = if pos < 8 { len - 8 } else { 0 };
                if let Some(dst) = buf.get_mut(tag_start..tag_start + tag_bytes.len()) {
                    dst.copy_from_slice(tag_bytes);
                }
                if let Some(last) = buf.last_mut() {
                    *last = b'\n';
                }
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b'A';
                }
                let old_s = String::from_utf8(buf.clone()).map_err(|e| e.to_string())?;
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b'B';
                }
                let new_s = String::from_utf8(buf).map_err(|e| e.to_string())?;
                old_lines.push(old_s);
                new_lines.push(new_s);
            }
            let old_refs: Vec<&str> = old_lines.iter().map(String::as_str).collect();
            let new_refs: Vec<&str> = new_lines.iter().map(String::as_str).collect();
            assert!(
                histogram_l1_exceeds_budget(&old_refs, &new_refs, BUDGET),
                "missed 1-byte columnar change at len={len}, pos={pos}"
            );
        }
    }

    // Exact 50k columnar workload (~90 B lines, middle column `005 status` -> `007 status`).
    const COL_N: usize = 50_000;
    let old_cols: Vec<String> = (0..COL_N)
        .map(|i| {
            format!(
                "row={i:06} | col1=alpha_0000000000 | col2=005 status | col3=tail_0000000000000000000000\n"
            )
        })
        .collect();
    let new_cols: Vec<String> = (0..COL_N)
        .map(|i| {
            format!(
                "row={i:06} | col1=alpha_0000000000 | col2=007 status | col3=tail_0000000000000000000000\n"
            )
        })
        .collect();
    let oc_refs: Vec<&str> = old_cols.iter().map(String::as_str).collect();
    let nc_refs: Vec<&str> = new_cols.iter().map(String::as_str).collect();
    assert!(histogram_l1_exceeds_budget(&oc_refs, &nc_refs, BUDGET));
    Ok(())
}

#[test]
fn first_diff_offset_and_mid_line_alpha_bravo_edge_cases() {
    const BUDGET: usize = 2_048;

    // Prefix / length-cutoff / empty / short (< 8 B) / identical cases.
    assert_eq!(first_diff_offset("", ""), 0);
    assert_eq!(first_diff_offset("", "abc"), 0);
    assert_eq!(first_diff_offset("abc", ""), 0);
    assert_eq!(first_diff_offset("abc", "abcdef"), 3);
    assert_eq!(first_diff_offset("abcdef", "abc"), 3);
    assert_eq!(first_diff_offset("same", "same"), 4);
    assert_eq!(first_diff_offset("a\n", "b\n"), 0);
    assert_eq!(first_diff_offset("ab1\n", "ab2\n"), 2);

    // UTF-8 mid-codepoint difference: 'а' (0xd0 0xb0) vs 'б' (0xd0 0xb1) shares byte 0.
    assert_eq!(first_diff_offset("а\n", "б\n"), 1);
    assert_eq!(first_diff_offset("привет\n", "приём\n"), 6);

    // Non-char-boundary probe_offset and out-of-range probe_offset never panic and stay deterministic.
    let utf8_line = "длинный-префикс-строки-статус-а-хвост-длинный-префикс\n";
    let (u1, u2) = (line_bucket(utf8_line, 1, 4_095), line_bucket(utf8_line, 1, 4_095));
    assert_eq!(u1, u2);
    assert!(u1 <= 4_095);
    let (s1, s2) = (line_bucket("а\n", 1, 4_095), line_bucket("а\n", 1, 4_095));
    assert_eq!(s1, s2);
    assert!(s1 <= 4_095);
    let (o1, o2) = (line_bucket("short\n", 500, 4_095), line_bucket("short\n", 500, 4_095));
    assert_eq!(o1, o2);
    assert!(o1 <= 4_095);

    // 50k columnar `alpha -> bravo` in the middle of ~180 B lines caught without HashMap.
    let pre = "p".repeat(80);
    let suf = "s".repeat(80);
    let old_mid: Vec<String> = (0..50_000usize)
        .map(|i| format!("{i:06}-{pre}-alpha-{suf}\n"))
        .collect();
    let new_mid: Vec<String> = (0..50_000usize)
        .map(|i| format!("{i:06}-{pre}-bravo-{suf}\n"))
        .collect();
    let om_refs: Vec<&str> = old_mid.iter().map(String::as_str).collect();
    let nm_refs: Vec<&str> = new_mid.iter().map(String::as_str).collect();
    assert!(histogram_l1_exceeds_budget(&om_refs, &nm_refs, BUDGET));

    // UTF-8 mid-codepoint columnar diff (`а` vs `б` in middle of > 60 B UTF-8 lines).
    let old_u: Vec<String> = (0..3_000usize)
        .map(|i| format!("{i:05}-строка-префикс-данных-статус-а-хвост-записи-длинный\n"))
        .collect();
    let new_u: Vec<String> = (0..3_000usize)
        .map(|i| format!("{i:05}-строка-префикс-данных-статус-б-хвост-записи-длинный\n"))
        .collect();
    let ou_refs: Vec<&str> = old_u.iter().map(String::as_str).collect();
    let nu_refs: Vec<&str> = new_u.iter().map(String::as_str).collect();
    assert!(histogram_l1_exceeds_budget(&ou_refs, &nu_refs, BUDGET));

    // Strict prefix cutoff on line 0 (`old[0]` shorter than `new[0]`, no trailing LF on `old[0]`).
    let mut old_pre: Vec<String> = vec!["prefix-line".into()];
    let mut new_pre: Vec<String> = vec!["prefix-line-extended-beyond-thirty-two-bytes-tail".into()];
    for i in 1..3_000usize {
        old_pre.push(format!("o-{i:05}-payload-alpha-000000000000000000000\n"));
        new_pre.push(format!("n-{i:05}-payload-bravo-000000000000000000000\n"));
    }
    let op_refs: Vec<&str> = old_pre.iter().map(String::as_str).collect();
    let np_refs: Vec<&str> = new_pre.iter().map(String::as_str).collect();
    assert!(histogram_l1_exceeds_budget(&op_refs, &np_refs, BUDGET));
}
