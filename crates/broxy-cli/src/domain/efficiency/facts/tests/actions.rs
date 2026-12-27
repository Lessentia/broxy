use super::*;

#[test]
fn verify_and_planned_actions_close_across_all_kinds_and_reject_mismatches() -> TestResult {
    let mut day = Day::default();
    let mut views = LogViewDay::default();
    for argv in [FACTS_PROJ, FACTS_RAW, GREP_VIEW] {
        for action in ["check", "read:planned", "repeat:planned"] {
            let cmd = args::parse(argv.iter().map(|&s| s.into()))?;
            let labels = Labels::from_env(&SignalEnv {
                purpose: EnvValue::Absent,
                reason: EnvValue::Absent,
                action: EnvValue::PresentText(action.into()),
                switch: EnvValue::Absent,
            });
            let mut call = Call::start(&cmd, labels).ok_or("expected observed command")?;
            call.dispatched();
            let out = Streams {
                stdout: 40,
                stderr: 0,
            };
            views.observe(&call, Delivery::Complete, out);
            day.record(Event::Finished(
                call,
                Delivery::Complete,
                out,
                Flush::Ordinary,
            ));
        }
    }
    let rep = serde_json::to_value(Day::report_with_companions(
        &[(
            &History::from([(10, day)]),
            &LogViewHistory::from([(10, views)]),
        )],
        &ReasonHistory::new(),
        10,
        7,
    ))?;
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "complete");
    assert_eq!(lv["log_facts_projected"]["planned_check_calls"], 3);
    assert_eq!(lv["log_facts_key_only"]["planned_check_calls"], 3);
    assert_eq!(lv["log_facts"]["planned_check_calls"], 6);
    assert_eq!(lv["grep_view"]["planned_check_calls"], 3);
    assert_eq!(
        rep["metrics"]["attribution"]["logs"]["planned_check_calls"],
        9
    );

    let f_one_v: LogViewDay = serde_json::from_value(
        json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 10}}, "verify_calls": {"log_facts_projected": 1}}),
    )?;
    let f_zero_v: LogViewDay = serde_json::from_value(
        json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 10}}}),
    )?;
    // Companion verify > legacy verify -> Inconsistent.
    assert_all_derived_null(&report_lv(&[(
        &History::from([(
            10,
            mk_eff(json!({"grep_view": gv_op(1, 1, 10)}), 0, json!({}))?,
        )]),
        &LogViewHistory::from([(10, f_one_v)]),
    )])?);
    // Missing companion verify with 0 other log calls & 0 gap -> Inconsistent.
    assert_all_derived_null(&report_lv(&[(
        &History::from([(
            10,
            mk_eff(json!({"grep_view": gv_op(1, 1, 10)}), 1, json!({}))?,
        )]),
        &LogViewHistory::from([(10, f_zero_v.clone())]),
    )])?);
    // Partial day where the 1 unattributed call is already consumed by retry -> Inconsistent.
    let e_part_bad = mk_eff(
        json!({"grep_view": gv_op(2, 2, 20)}),
        1,
        json!({"grep_view": {"other": 1}}),
    )?;
    assert_all_derived_null(&report_lv(&[(
        &History::from([(10, e_part_bad)]),
        &LogViewHistory::from([(10, f_zero_v.clone())]),
    )])?);
    // Valid neighbor: 1 `slice` call can absorb legacy verify=1.
    let e_slice = mk_eff(
        json!({"grep_view": gv_op(1, 1, 10), "slice": gv_op(1, 1, 10)}),
        1,
        json!({}),
    )?;
    assert_eq!(
        report_lv(&[(
            &History::from([(10, e_slice)]),
            &LogViewHistory::from([(10, f_zero_v)])
        )])?["status"],
        "complete"
    );

    // Conservation-valid 30-day saturation fits 96 KiB archive / 4 KiB active & round-trips.
    let share = u64::MAX / 21;
    let rem = u64::MAX - share * 20;
    let mut full = LogViewDay::default();
    let reasons: BTreeMap<Reason, u64> = [
        Reason::Planned,
        Reason::MissingDetail,
        Reason::CaptureGap,
        Reason::ReferenceUnavailable,
        Reason::FilterFailure,
        Reason::ChildFailure,
        Reason::WrongRequest,
        Reason::ChangedInput,
        Reason::Other,
        Reason::Unknown,
    ]
    .into_iter()
    .map(|r| (r, share))
    .collect();
    for kind in LogViewKind::ALL {
        full.views.insert(
            kind,
            LogViewTotals {
                calls: u64::MAX,
                complete: u64::MAX,
                output_bytes: u64::MAX,
            },
        );
        full.verify_calls.insert(kind, rem);
        full.retry_reasons.insert(kind, reasons.clone());
        full.drill_reasons.insert(kind, reasons.clone());
    }
    assert!(serde_json::to_vec(&BTreeMap::from([(100u64, &full)]))?.len() <= 4 * 1024);
    let packed = serde_json::to_vec(
        &(0..30)
            .map(|age| (100 - age, &full))
            .collect::<BTreeMap<_, _>>(),
    )?;
    assert!(packed.len() <= 96 * 1024);
    let _: LogViewHistory = serde_json::from_slice(&packed)?;
    Ok(())
}
