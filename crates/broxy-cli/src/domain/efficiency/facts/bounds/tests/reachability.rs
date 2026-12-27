use super::*;

#[test]
fn subset_sum_cross_axis_coupling_and_atomic_reason_bounds() -> TestResult {
    // 3-source subset-sum where NO single item exceeds target: {10, 10, 20} vs (25, 15).
    let views_3: LogViewDay = serde_json::from_value(json!({
        "views": {
            "log_facts_projected": {"calls": 2, "complete": 1, "output_bytes": 10},
            "log_facts_key_only": {"calls": 2, "complete": 1, "output_bytes": 10},
            "grep_view": {"calls": 2, "complete": 1, "output_bytes": 20}
        },
        "verify_calls": {"log_facts_projected": 1, "log_facts_key_only": 1, "grep_view": 1},
        "drill_reasons": {
            "log_facts_projected": {"missing_detail": 1},
            "log_facts_key_only": {"missing_detail": 1},
            "grep_view": {"missing_detail": 1}
        }
    }))?;
    let eff_3_bad = mk_day(
        json!({"grep_view": op_val(6, 3, 40)}),
        json!({"verify": {"calls": 3, "output_bytes": 25}, "drill": {"calls": 3, "output_bytes": 15}}),
        json!({"other": {"calls": 3, "output_bytes": 25}, "forced": {"calls": 3, "output_bytes": 15}}),
        json!({"grep_view": {"missing_detail": 3}}),
        json!({}),
    )?;
    assert_eq!(status_of(eff_3_bad, views_3.clone())?, "inconsistent");
    let eff_3_ok = mk_day(
        json!({"grep_view": op_val(6, 3, 40)}),
        json!({"verify": {"calls": 3, "output_bytes": 20}, "drill": {"calls": 3, "output_bytes": 20}}),
        json!({"other": {"calls": 3, "output_bytes": 20}, "forced": {"calls": 3, "output_bytes": 20}}),
        json!({"grep_view": {"missing_detail": 3}}),
        json!({}),
    )?;
    assert_eq!(status_of(eff_3_ok, views_3)?, "complete");

    // Cross-axis (Purpose x Drill) coupling: feasible on each axis alone, impossible jointly.
    let views_x: LogViewDay = serde_json::from_value(json!({
        "views": {
            "log_facts_projected": {"calls": 2, "complete": 1, "output_bytes": 10},
            "grep_view": {"calls": 2, "complete": 1, "output_bytes": 20}
        },
        "verify_calls": {"log_facts_projected": 1, "grep_view": 1},
        "drill_reasons": {
            "log_facts_projected": {"filter_failure": 1},
            "grep_view": {"missing_detail": 1}
        }
    }))?;
    let eff_x_bad = mk_day(
        json!({"grep_view": op_val(4, 2, 30)}),
        json!({"verify": {"calls": 2, "output_bytes": 10}, "drill": {"calls": 2, "output_bytes": 20}}),
        json!({"other": {"calls": 3, "output_bytes": 30}, "forced": {"calls": 1, "output_bytes": 0}}),
        json!({"grep_view": {"filter_failure": 1, "missing_detail": 1}}),
        json!({}),
    )?;
    assert_eq!(status_of(eff_x_bad, views_x.clone())?, "inconsistent");
    let eff_x_ok = mk_day(
        json!({"grep_view": op_val(4, 2, 30)}),
        json!({"verify": {"calls": 2, "output_bytes": 10}, "drill": {"calls": 2, "output_bytes": 20}}),
        json!({"other": {"calls": 3, "output_bytes": 10}, "forced": {"calls": 1, "output_bytes": 20}}),
        json!({"grep_view": {"filter_failure": 1, "missing_detail": 1}}),
        json!({}),
    )?;
    assert_eq!(status_of(eff_x_ok, views_x)?, "complete");

    // Indivisible complete=1 follow-up kind cannot split across two reasons.
    let views_r: LogViewDay = serde_json::from_value(json!({
        "views": {"log_facts_projected": {"calls": 2, "complete": 1, "output_bytes": 20}},
        "drill_reasons": {"log_facts_projected": {"missing_detail": 1, "capture_gap": 1}}
    }))?;
    let eff_r_bad = mk_day(
        json!({"grep_view": op_val(2, 1, 20)}),
        json!({"drill": {"calls": 2, "output_bytes": 20}}),
        json!({"forced": {"calls": 2, "output_bytes": 20}}),
        json!({"grep_view": {"missing_detail": 1, "capture_gap": 1}}),
        json!({"missing_detail": {"calls": 1, "output_bytes": 10}, "capture_gap": {"calls": 1, "output_bytes": 10}}),
    )?;
    assert_eq!(status_of(eff_r_bad, views_r.clone())?, "inconsistent");
    let eff_r_ok = mk_day(
        json!({"grep_view": op_val(2, 1, 20)}),
        json!({"drill": {"calls": 2, "output_bytes": 20}}),
        json!({"forced": {"calls": 2, "output_bytes": 20}}),
        json!({"grep_view": {"missing_detail": 1, "capture_gap": 1}}),
        json!({"missing_detail": {"calls": 1, "output_bytes": 20}, "capture_gap": {"calls": 1, "output_bytes": 0}}),
    )?;
    assert_eq!(status_of(eff_r_ok, views_r)?, "complete");
    Ok(())
}

#[test]
fn flexible_pigeonhole_scale_invariance_gcd_and_sound_budget_cutoff() -> TestResult {
    // Valid flexible complete-call pigeonhole: slice (3,2,20) puts 1 complete (20 B) in verify
    // and 1 complete (0 B) + 1 incomplete in drill.
    let views_f: LogViewDay = serde_json::from_value(json!({
        "views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 10}},
        "verify_calls": {"log_facts_projected": 1}
    }))?;
    let eff_f = mk_day(
        json!({"grep_view": op_val(1, 1, 10), "slice": op_val(3, 2, 20)}),
        json!({"verify": {"calls": 2, "output_bytes": 30}, "drill": {"calls": 2, "output_bytes": 0}}),
        json!({"other": {"calls": 2, "output_bytes": 30}, "forced": {"calls": 2, "output_bytes": 0}}),
        json!({}),
        json!({}),
    )?;
    assert_eq!(status_of(eff_f, views_f)?, "complete");

    // Scale invariance at 10^18 bytes + 11-source parity UNSAT pruned by GCD at 0 nodes.
    let atomic = |fixed: [u128; 4], b: u128| AxisSource {
        fixed,
        flex_mask: 0,
        flex: Interval::exact(0),
        complete: Interval::exact(1),
        bytes: Interval::exact(b),
        cross_byte_caps: [Bound::Unbounded; 16],
    };
    let even_11: Vec<_> = (0u128..11)
        .map(|i| atomic([1, 1, 1, 1], 1_000_000_000_000_000_000 + i * 2))
        .collect();
    let total_11: u128 = even_11.iter().map(|s| s.bytes.min).sum();
    let odd_q = (total_11 / 4) | 1;
    let rem_q = total_11 - odd_q * 3;
    let dem_11 = AxisDemands::new(
        [
            BucketDemand {
                calls: Interval::exact(11),
                bytes: Interval::exact(odd_q),
            },
            BucketDemand {
                calls: Interval::exact(11),
                bytes: Interval::exact(odd_q),
            },
            BucketDemand {
                calls: Interval::exact(11),
                bytes: Interval::exact(odd_q),
            },
            BucketDemand {
                calls: Interval::exact(11),
                bytes: Interval::exact(rem_q),
            },
        ],
        4,
    );
    let (ok_gcd, nodes_gcd) = solve_with_budget(&even_11, &dem_11, 4096);
    assert_eq!(ok_gcd, Err(LogViewStatus::Inconsistent));
    assert_eq!(nodes_gcd, 0);

    // A stopped search proves neither consistency nor a contradiction.
    // Full search rejects the same {7, 10, 20} vs (25, 12).
    let sub3 = [
        atomic([1, 0, 1, 0], 7),
        atomic([1, 0, 1, 0], 10),
        atomic([1, 0, 1, 0], 20),
    ];
    let dem3 = AxisDemands::new(
        [
            BucketDemand {
                calls: Interval::exact(3),
                bytes: Interval::exact(25),
            },
            BucketDemand::empty(),
            BucketDemand {
                calls: Interval::exact(3),
                bytes: Interval::exact(12),
            },
            BucketDemand::empty(),
        ],
        4,
    );
    let (ok_full, nodes_full) = solve_with_budget(&sub3, &dem3, 4096);
    assert_eq!(ok_full, Err(LogViewStatus::Inconsistent));
    assert!(nodes_full <= 4);
    let (ok_zero, _) = solve_with_budget(&sub3, &dem3, 0);
    assert_eq!(ok_zero, Err(LogViewStatus::Unavailable));
    let legal = [
        atomic([1, 0, 1, 0], 7),
        atomic([1, 0, 1, 0], 18),
        atomic([1, 0, 1, 0], 12),
    ];
    assert_eq!(solve_with_budget(&legal, &dem3, 4096).0, Ok(()));
    assert_eq!(
        solve_with_budget(&legal, &dem3, 0).0,
        Err(LogViewStatus::Unavailable)
    );
    Ok(())
}
