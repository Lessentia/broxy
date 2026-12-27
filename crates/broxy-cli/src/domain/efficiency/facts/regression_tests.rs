//! Regression tests for Astra audit findings on `b471da5` and their defect families:
//! 1) Cross-axis homogeneous byte/complete/purpose/drill/reason bounds (and valid neighbors).
//! 2) Report-window merging preserving reasons across primary + overflow at `u64::MAX`.
//! 3) Saturated `(u64::MAX, u64::MAX, bytes)` closure returning `partial` with exact byte gap.

mod saturation;

use serde_json::{Value, json};

use super::*;
use crate::domain::{
    args,
    efficiency::{Day, EnvValue, Event, Flush, History, Labels, ReasonHistory, SignalEnv},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FACTS_PROJ: &[&str] = &[
    "log",
    "facts",
    "--field",
    "status",
    "{{ref:log_1|len=10|a..b}}",
    "k01",
];
const GREP_VIEW: &[&str] = &["log", "grep", "-C", "2", "{{ref:log_1|len=10|a..b}}", "err"];
const SLICE_OP: &[&str] = &["log", "slice", "{{ref:log_1|len=10|a..b}}", "1..5"];

fn rec_act(
    day: &mut Day,
    views: &mut LogViewDay,
    argv: &[&str],
    action: &str,
    bytes: u64,
) -> TestResult {
    let cmd = args::parse(argv.iter().map(|&s| s.into()))?;
    let labels = Labels::from_env(&SignalEnv {
        purpose: EnvValue::Absent,
        reason: EnvValue::Absent,
        action: EnvValue::PresentText(action.into()),
        switch: EnvValue::Absent,
    });
    rec_labels(day, views, &cmd, labels, bytes)
}

fn rec_labels(
    day: &mut Day,
    views: &mut LogViewDay,
    cmd: &Command,
    labels: Labels,
    bytes: u64,
) -> TestResult {
    let mut call = Call::start(cmd, labels).ok_or("expected observed command")?;
    call.dispatched();
    let out = Streams {
        stdout: bytes,
        stderr: 0,
    };
    views.observe(&call, Delivery::Complete, out);
    day.record(Event::Finished(
        call,
        Delivery::Complete,
        out,
        Flush::Ordinary,
    ));
    Ok(())
}

fn report_json(shards: &[(&History, &LogViewHistory)]) -> TestResult<Value> {
    Ok(serde_json::to_value(Day::report_with_companions(
        shards,
        &ReasonHistory::new(),
        10,
        7,
    ))?)
}

fn assert_inconsistent(rep: &Value) {
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "inconsistent", "{lv}");
    assert!(lv["total_views"]["calls"].is_null(), "{lv}");
    assert!(lv["unattributed"]["output_bytes"].is_null(), "{lv}");
    assert!(lv["log_facts"]["planned_check_calls"].is_null(), "{lv}");
    assert!(lv["grep_view"]["forced_rework_calls"].is_null(), "{lv}");
}

fn assert_bounds(node: &Value, lo: f64, hi: f64) {
    assert!(
        node["lower"]
            .as_f64()
            .is_some_and(|v| (v - lo).abs() < 1e-12),
        "node={node} lo={lo}"
    );
    assert!(
        node["upper"]
            .as_f64()
            .is_some_and(|v| (v - hi).abs() < 1e-12),
        "node={node} hi={hi}"
    );
}

fn mk_day(gv: (u64, u64, u64), lp: Value, ld: Value, dr: Value, rr: Value) -> TestResult<Day> {
    Ok(serde_json::from_value(json!({
        "operations": {"grep_view": {
            "calls": gv.0, "complete": gv.1, "input_bytes": 0, "output_bytes": gv.2, "expanded_bytes": 0
        }},
        "retry_reasons": rr, "drill_reasons": dr,
        "child": {}, "stage": {}, "delivery": {}, "measurement": {},
        "purpose": lp, "reason": {}, "mode_switch": {},
        "log_purpose": lp, "log_drill": ld, "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0}, "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0, "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0, "capture_abort_requested": 0, "late_flush_failed": 0
    }))?)
}

fn swapped_verify_and_drill(views: &LogViewDay) -> LogViewDay {
    let mut out = LogViewDay {
        views: views.views.clone(),
        ..LogViewDay::default()
    };
    out.verify_calls.insert(LogViewKind::GrepView, 1);
    out.drill_reasons
        .entry(LogViewKind::LogFactsProjected)
        .or_default()
        .insert(Reason::MissingDetail, 1);
    out
}

#[test]
fn finding2_report_merge_preserves_reasons_across_shards_and_days_at_u64_max() -> TestResult {
    let (max, n) = (u64::MAX, u64::MAX - 1);
    let e_pri = mk_day(
        (n, n, n),
        json!({"verify": {"calls": n, "output_bytes": n}}),
        json!({"other": {"calls": n, "output_bytes": n}}),
        json!({}),
        json!({}),
    )?;
    let f_pri: LogViewDay = serde_json::from_value(json!({
        "views": {"grep_view": {"calls": n, "complete": n, "output_bytes": n}},
        "verify_calls": {"grep_view": n}
    }))?;
    let e_ov = mk_day(
        (2, 2, 40),
        json!({"drill": {"calls": 2, "output_bytes": 40}}),
        json!({"forced": {"calls": 2, "output_bytes": 40}}),
        json!({"grep_view": {"missing_detail": 2}}),
        json!({}),
    )?;
    let f_ov: LogViewDay = serde_json::from_value(json!({
        "views": {"grep_view": {"calls": 2, "complete": 2, "output_bytes": 40}},
        "drill_reasons": {"grep_view": {"missing_detail": 2}}
    }))?;
    let rep = report_json(&[
        (
            &History::from([(10, e_pri)]),
            &LogViewHistory::from([(10, f_pri)]),
        ),
        (
            &History::from([(10, e_ov)]),
            &LogViewHistory::from([(10, f_ov)]),
        ),
    ])?;
    assert_eq!(rep["metrics"]["log_views"]["status"], "complete");
    assert_eq!(
        rep["metrics"]["log_views"]["unattributed"],
        json!({"calls": 0, "complete": 0, "output_bytes": 0})
    );
    assert_eq!(
        rep["metrics"]["log_views"]["grep_view"]["forced_rework_calls"],
        2
    );
    assert_eq!(
        rep["metrics"]["log_views"]["grep_view"]["planned_check_calls"],
        n
    );
    assert!(rep["metrics"]["log_views"]["grep_view"]["calls"].is_null());
    assert_eq!(
        rep["counts"]["drill_reasons"]["grep_view"]["missing_detail"],
        2
    );
    assert_eq!(
        rep["log_views"]["drill_reasons"]["grep_view"]["missing_detail"],
        2
    );
    assert_eq!(rep["log_views"]["verify_calls"]["grep_view"], n);

    // On-disk `merge` at `calls == u64::MAX` must NOT absorb dropped bytes into saturated verify.
    let mut sat: LogViewDay = serde_json::from_value(json!({
        "views": {"grep_view": {"calls": max, "complete": max, "output_bytes": 10}},
        "verify_calls": {"grep_view": max}
    }))?;
    let delta: LogViewDay = serde_json::from_value(json!({
        "views": {"grep_view": {"calls": 1, "complete": 1, "output_bytes": 20}},
        "drill_reasons": {"grep_view": {"missing_detail": 1}}
    }))?;
    sat.merge(&delta);
    assert_eq!(
        sat.views
            .get(&LogViewKind::GrepView)
            .map(|v| v.output_bytes),
        Some(10)
    );
    assert_eq!(
        serde_json::from_slice::<LogViewDay>(&serde_json::to_vec(&sat)?)?,
        sat
    );
    Ok(())
}

#[test]
fn finding3_saturated_counts_with_exact_byte_gap_reports_partial_not_inconsistent() -> TestResult {
    let max = u64::MAX;
    let comp: LogViewDay = serde_json::from_value(json!({
        "views": {"log_facts_projected": {"calls": max, "complete": max, "output_bytes": 10}},
        "verify_calls": {"log_facts_projected": max}
    }))?;

    // Exact Astra case: legacy (MAX, MAX, 30) vs companion (MAX, MAX, 10) -> Partial with 20 B gap.
    let eff = mk_day(
        (max, max, 30),
        json!({"verify": {"calls": max, "output_bytes": 10}, "drill": {"calls": 1, "output_bytes": 20}}),
        json!({"other": {"calls": max, "output_bytes": 10}, "forced": {"calls": 1, "output_bytes": 20}}),
        json!({}),
        json!({}),
    )?;
    let lv = &report_json(&[(
        &History::from([(10, eff)]),
        &LogViewHistory::from([(10, comp.clone())]),
    )])?["metrics"]["log_views"];
    assert_eq!(lv["status"], "partial");
    assert_eq!(
        lv["total_views"],
        json!({"calls": null, "complete": null, "output_bytes": 30})
    );
    assert_eq!(
        lv["unattributed"],
        json!({"calls": null, "complete": null, "output_bytes": 20})
    );
    assert!(lv["log_facts_projected"]["share_of_views"]["lower"].is_null());
    assert_bounds(
        &lv["log_facts_projected"]["byte_share_of_views"],
        1.0 / 3.0,
        1.0,
    );

    // Sibling: (MAX, MAX, MAX) vs (MAX, MAX, 10) -> Partial (all axes saturated).
    let eff_all_sat = mk_day(
        (max, max, max),
        json!({"verify": {"calls": max, "output_bytes": 10}, "drill": {"calls": 1, "output_bytes": max}}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let lv_sat = &report_json(&[(
        &History::from([(10, eff_all_sat)]),
        &LogViewHistory::from([(10, comp.clone())]),
    )])?["metrics"]["log_views"];
    assert_eq!(lv_sat["status"], "partial");
    assert_eq!(
        lv_sat["unattributed"],
        json!({"calls": null, "complete": null, "output_bytes": null})
    );

    // Sibling: (MAX, MAX, 10) vs (MAX, MAX, 10) + unattributed 0-byte drill -> Partial (null, null, 0).
    let eff_zb = mk_day(
        (max, max, 10),
        json!({"verify": {"calls": max, "output_bytes": 10}, "drill": {"calls": 1, "output_bytes": 0}}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let lv_zb = &report_json(&[(
        &History::from([(10, eff_zb)]),
        &LogViewHistory::from([(10, comp.clone())]),
    )])?["metrics"]["log_views"];
    assert_eq!(lv_zb["status"], "partial");
    assert_eq!(
        lv_zb["unattributed"],
        json!({"calls": null, "complete": null, "output_bytes": 0})
    );

    // Nearest inconsistent neighbors:
    let comp_10: LogViewDay = serde_json::from_value(
        json!({"views": {"log_facts_projected": {"calls": max, "complete": 10, "output_bytes": 10}}}),
    )?;
    assert_inconsistent(&report_json(&[(
        &History::from([(
            10,
            mk_day((max, 10, 30), json!({}), json!({}), json!({}), json!({}))?,
        )]),
        &LogViewHistory::from([(10, comp_10)]),
    )])?);
    let comp_30: LogViewDay = serde_json::from_value(
        json!({"views": {"log_facts_projected": {"calls": max, "complete": max, "output_bytes": 30}}}),
    )?;
    assert_inconsistent(&report_json(&[(
        &History::from([(
            10,
            mk_day((max, max, 10), json!({}), json!({}), json!({}), json!({}))?,
        )]),
        &LogViewHistory::from([(10, comp_30)]),
    )])?);
    let eff_bad_v = mk_day(
        (max, max, 30),
        json!({"verify": {"calls": max, "output_bytes": 5}, "drill": {"calls": 1, "output_bytes": 25}}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    assert_inconsistent(&report_json(&[(
        &History::from([(10, eff_bad_v)]),
        &LogViewHistory::from([(10, comp)]),
    )])?);
    Ok(())
}

mod homogeneous;
