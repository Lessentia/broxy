use super::*;

#[test]
fn finding1_swapped_tags_rejected_by_homogeneous_byte_and_complete_bounds() -> TestResult {
    // Exact Astra case: facts(check) 10 B + grep_view(read:missing_detail) 20 B.
    let (mut day, mut views) = (Day::default(), LogViewDay::default());
    rec_act(&mut day, &mut views, FACTS_PROJ, "check", 10)?;
    rec_act(&mut day, &mut views, GREP_VIEW, "read:missing_detail", 20)?;
    let ok = report_json(&[(
        &History::from([(10, day)]),
        &LogViewHistory::from([(10, views.clone())]),
    )])?;
    assert_eq!(ok["metrics"]["log_views"]["status"], "complete");
    assert_eq!(
        ok["metrics"]["log_views"]["log_facts_projected"]["planned_check_calls"],
        1
    );
    assert_eq!(
        ok["metrics"]["log_views"]["grep_view"]["forced_rework_calls"],
        1
    );

    let swapped = swapped_verify_and_drill(&views);
    let (mut day2, mut scratch) = (Day::default(), LogViewDay::default());
    rec_act(&mut day2, &mut scratch, FACTS_PROJ, "check", 10)?;
    rec_act(
        &mut day2,
        &mut scratch,
        GREP_VIEW,
        "read:missing_detail",
        20,
    )?;
    assert_inconsistent(&report_json(&[(
        &History::from([(10, day2)]),
        &LogViewHistory::from([(10, swapped.clone())]),
    )])?);

    // Unrelated `log slice` (Initial, 5 B) must NOT mask the swap when drill calls are exhausted.
    let (mut day_s, mut scratch_s) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_s, &mut scratch_s, FACTS_PROJ, "check", 10)?;
    rec_act(
        &mut day_s,
        &mut scratch_s,
        GREP_VIEW,
        "read:missing_detail",
        20,
    )?;
    rec_act(&mut day_s, &mut scratch_s, SLICE_OP, "start", 5)?;
    assert_inconsistent(&report_json(&[(
        &History::from([(10, day_s)]),
        &LogViewHistory::from([(10, swapped)]),
    )])?);

    // Zero-byte verify swap: facts(check) 0 B + grep_view(read:missing_detail) 20 B.
    let (mut day_z, mut views_z) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_z, &mut views_z, FACTS_PROJ, "check", 0)?;
    rec_act(
        &mut day_z,
        &mut views_z,
        GREP_VIEW,
        "read:missing_detail",
        20,
    )?;
    let swap_z = swapped_verify_and_drill(&views_z);
    assert_inconsistent(&report_json(&[(
        &History::from([(10, day_z)]),
        &LogViewHistory::from([(10, swap_z)]),
    )])?);

    // Same-bucket reason swap: missing_detail (10 B) vs capture_gap (20 B) caught via `reason`.
    let (mut day_r, mut views_r) = (Day::default(), LogViewDay::default());
    rec_act(
        &mut day_r,
        &mut views_r,
        FACTS_PROJ,
        "read:missing_detail",
        10,
    )?;
    rec_act(&mut day_r, &mut views_r, GREP_VIEW, "read:capture_gap", 20)?;
    let mut swap_r = LogViewDay {
        views: views_r.views,
        ..LogViewDay::default()
    };
    swap_r
        .drill_reasons
        .entry(LogViewKind::LogFactsProjected)
        .or_default()
        .insert(Reason::CaptureGap, 1);
    swap_r
        .drill_reasons
        .entry(LogViewKind::GrepView)
        .or_default()
        .insert(Reason::MissingDetail, 1);
    assert_inconsistent(&report_json(&[(
        &History::from([(10, day_r)]),
        &LogViewHistory::from([(10, swap_r)]),
    )])?);

    // Complete-call pigeonhole contradiction (byte bounds pass; complete count fails).
    let eff_k = mk_day(
        (4, 3, 10),
        json!({"verify": {"calls": 2, "output_bytes": 0}, "drill": {"calls": 1, "output_bytes": 5}, "retry": {"calls": 1, "output_bytes": 5}}),
        json!({"other": {"calls": 3, "output_bytes": 5}, "forced": {"calls": 1, "output_bytes": 5}}),
        json!({"grep_view": {"missing_detail": 1}}),
        json!({"grep_view": {"other": 1}}),
    )?;
    let comp_k: LogViewDay = serde_json::from_value(json!({
        "views": {
            "log_facts_projected": {"calls": 2, "complete": 2, "output_bytes": 0},
            "grep_view": {"calls": 2, "complete": 1, "output_bytes": 10}
        },
        "verify_calls": {"log_facts_projected": 2},
        "drill_reasons": {"grep_view": {"missing_detail": 1}},
        "retry_reasons": {"grep_view": {"other": 1}}
    }))?;
    assert_inconsistent(&report_json(&[(
        &History::from([(10, eff_k)]),
        &LogViewHistory::from([(10, comp_k)]),
    )])?);
    Ok(())
}

#[test]
fn finding1_valid_non_homogeneous_and_boundary_neighbors_never_false_fail() -> TestResult {
    // 1. Indistinguishable equal-byte swap (15 B vs 15 B) stays Complete (no invented conflict).
    let (mut day_eq, mut views_eq) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_eq, &mut views_eq, FACTS_PROJ, "check", 15)?;
    rec_act(
        &mut day_eq,
        &mut views_eq,
        GREP_VIEW,
        "read:missing_detail",
        15,
    )?;
    let swap_eq = swapped_verify_and_drill(&views_eq);
    assert_eq!(
        report_json(&[(
            &History::from([(10, day_eq)]),
            &LogViewHistory::from([(10, swap_eq)])
        )])?["metrics"]["log_views"]["status"],
        "complete"
    );

    // 2. Mixed kind (30 B: 1 verify + 1 drill) + homogeneous verify kind (100 B):
    //    exact 1-byte boundary: verify=100, drill=30 -> Complete; verify=99, drill=31 -> Inconsistent.
    let comp_mix: LogViewDay = serde_json::from_value(json!({
        "views": {
            "log_facts_projected": {"calls": 2, "complete": 2, "output_bytes": 30},
            "grep_view": {"calls": 1, "complete": 1, "output_bytes": 100}
        },
        "verify_calls": {"log_facts_projected": 1, "grep_view": 1},
        "drill_reasons": {"log_facts_projected": {"missing_detail": 1}}
    }))?;
    let eff_ok = mk_day(
        (3, 3, 130),
        json!({"verify": {"calls": 2, "output_bytes": 100}, "drill": {"calls": 1, "output_bytes": 30}}),
        json!({"other": {"calls": 2, "output_bytes": 100}, "forced": {"calls": 1, "output_bytes": 30}}),
        json!({"grep_view": {"missing_detail": 1}}),
        json!({}),
    )?;
    assert_eq!(
        report_json(&[(
            &History::from([(10, eff_ok)]),
            &LogViewHistory::from([(10, comp_mix.clone())])
        )])?["metrics"]["log_views"]["status"],
        "complete"
    );
    let eff_bad = mk_day(
        (3, 3, 130),
        json!({"verify": {"calls": 2, "output_bytes": 99}, "drill": {"calls": 1, "output_bytes": 31}}),
        json!({"other": {"calls": 2, "output_bytes": 99}, "forced": {"calls": 1, "output_bytes": 31}}),
        json!({"grep_view": {"missing_detail": 1}}),
        json!({}),
    )?;
    assert_inconsistent(&report_json(&[(
        &History::from([(10, eff_bad)]),
        &LogViewHistory::from([(10, comp_mix)]),
    )])?);

    // 3. `read:filter_failure` maps to `Drill::Other` (not `Forced`), and Verify+Other is valid.
    let (mut day_ff, mut views_ff) = (Day::default(), LogViewDay::default());
    rec_act(
        &mut day_ff,
        &mut views_ff,
        FACTS_PROJ,
        "read:filter_failure",
        15,
    )?;
    let cmd_gv = args::parse(GREP_VIEW.iter().map(|&s| s.into()))?;
    rec_labels(
        &mut day_ff,
        &mut views_ff,
        &cmd_gv,
        Labels::parse("verify", "other", "unchanged"),
        25,
    )?;
    assert_eq!(
        report_json(&[(
            &History::from([(10, day_ff)]),
            &LogViewHistory::from([(10, views_ff)])
        )])?["metrics"]["log_views"]["status"],
        "complete"
    );

    // 4. Mixed kind with 1 failed + 1 complete (20 B) stays Complete for either byte owner.
    let comp_fc: LogViewDay = serde_json::from_value(json!({
        "views": {"log_facts_projected": {"calls": 2, "complete": 1, "output_bytes": 20}},
        "verify_calls": {"log_facts_projected": 1},
        "drill_reasons": {"log_facts_projected": {"missing_detail": 1}}
    }))?;
    for (vb, db) in [(0, 20), (20, 0)] {
        let eff_fc = mk_day(
            (2, 1, 20),
            json!({"verify": {"calls": 1, "output_bytes": vb}, "drill": {"calls": 1, "output_bytes": db}}),
            json!({"other": {"calls": 1, "output_bytes": vb}, "forced": {"calls": 1, "output_bytes": db}}),
            json!({"grep_view": {"missing_detail": 1}}),
            json!({}),
        )?;
        assert_eq!(
            report_json(&[(
                &History::from([(10, eff_fc)]),
                &LogViewHistory::from([(10, comp_fc.clone())])
            )])?["metrics"]["log_views"]["status"],
            "complete"
        );
    }
    Ok(())
}
