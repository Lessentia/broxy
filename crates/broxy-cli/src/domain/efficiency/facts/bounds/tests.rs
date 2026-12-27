//! Unit tests for exact Layer 1 call-budget bounds and Layer 2 discrete support reachability:
//! Astra findings #1 & #2, valid equal/mixed/zero-complete neighbors, cross-axis coupling,
//! atomic reason bounds, scale invariance, GCD pruning, and sound budget cutoffs.

mod joint;

use serde_json::{Value, json};

use super::super::{LogViewDay, LogViewHistory, LogViewKind, LogViewStatus};
use super::interval::{Bound, Interval};
use super::layer1::{AxisDemands, BucketDemand};
use super::solver::solve_with_budget;
use super::sources::AxisSource;
use crate::domain::{
    args,
    efficiency::{
        Call, Day, Delivery, EnvValue, Event, Flush, History, Labels, Reason, ReasonHistory,
        SignalEnv, Streams,
    },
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
const GREP_RAW_VIEW: &[&str] = &[
    "log",
    "grep",
    "-C",
    "2",
    "--raw",
    "{{ref:log_1|len=10|a..b}}",
    "err",
];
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
    let mut call = Call::start(&cmd, labels).ok_or("expected observed command")?;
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

fn status_of(day: Day, views: LogViewDay) -> TestResult<String> {
    let h = History::from([(10, day)]);
    let f = LogViewHistory::from([(10, views)]);
    let rep = Day::report_with_companions(&[(&h, &f)], &ReasonHistory::new(), 10, 7);
    let val = serde_json::to_value(rep)?;
    val.pointer("/metrics/log_views/status")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "missing log_views status".into())
}

fn swap_first_two(views: &LogViewDay) -> LogViewDay {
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

fn mk_day(ops: Value, lp: Value, ld: Value, dr: Value, reason: Value) -> TestResult<Day> {
    Ok(serde_json::from_value(json!({
        "operations": ops, "retry_reasons": {}, "drill_reasons": dr,
        "child": {}, "stage": {}, "delivery": {}, "measurement": {},
        "purpose": lp, "reason": reason, "mode_switch": {},
        "log_purpose": lp, "log_drill": ld, "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0}, "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0, "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0, "capture_abort_requested": 0, "late_flush_failed": 0
    }))?)
}

fn op_val(calls: u64, complete: u64, bytes: u64) -> Value {
    json!({"calls": calls, "complete": complete, "input_bytes": 0, "output_bytes": bytes, "expanded_bytes": 0})
}

fn mk_two_kind_views(a: (u64, u64, u64), b: (u64, u64, u64)) -> TestResult<LogViewDay> {
    Ok(serde_json::from_value(json!({
        "views": {
            "log_facts_projected": {"calls": a.0, "complete": a.1, "output_bytes": a.2},
            "grep_view": {"calls": b.0, "complete": b.1, "output_bytes": b.2}
        },
        "verify_calls": {"log_facts_projected": 1, "grep_view": 1},
        "drill_reasons": {
            "log_facts_projected": {"missing_detail": 1},
            "grep_view": {"missing_detail": 1}
        }
    }))?)
}

#[test]
fn astra1_one_call_cannot_pay_for_two_outputs_and_neighbors() -> TestResult {
    // Exact Astra #1: facts(check) 10, grep_view(read:missing_detail) 20,
    // slice(check) 15, grep_view_raw(read:missing_detail) 15.
    let (mut day, mut views) = (Day::default(), LogViewDay::default());
    rec_act(&mut day, &mut views, FACTS_PROJ, "check", 10)?;
    rec_act(&mut day, &mut views, GREP_VIEW, "read:missing_detail", 20)?;
    rec_act(&mut day, &mut views, SLICE_OP, "check", 15)?;
    rec_act(
        &mut day,
        &mut views,
        GREP_RAW_VIEW,
        "read:missing_detail",
        15,
    )?;
    let swapped = swap_first_two(&views);
    let raw_day = serde_json::to_value(&day)?;
    assert_eq!(status_of(day, views)?, "complete");

    // Swapped companion must fail even when drill_reasons on grep_view_raw are stripped.
    let day_swap: Day = serde_json::from_value(raw_day.clone())?;
    assert_eq!(status_of(day_swap, swapped.clone())?, "inconsistent");
    let mut stripped_val = raw_day;
    if let Some(map) = stripped_val
        .pointer_mut("/drill_reasons")
        .and_then(Value::as_object_mut)
    {
        map.remove("grep_view_raw");
    }
    let day_stripped: Day = serde_json::from_value(stripped_val)?;
    assert_eq!(status_of(day_stripped, swapped)?, "inconsistent");

    // Harder sibling: slice 25 B + grep_view_raw 15 B (enforced drill tag prevents slice rescue).
    let (mut day_h, mut views_h) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_h, &mut views_h, FACTS_PROJ, "check", 10)?;
    rec_act(
        &mut day_h,
        &mut views_h,
        GREP_VIEW,
        "read:missing_detail",
        20,
    )?;
    rec_act(&mut day_h, &mut views_h, SLICE_OP, "check", 25)?;
    rec_act(
        &mut day_h,
        &mut views_h,
        GREP_RAW_VIEW,
        "read:missing_detail",
        15,
    )?;
    assert_eq!(status_of(day_h, swap_first_two(&views_h))?, "inconsistent");

    // Valid equal-byte neighbor (15, 15, 15, 15): swapped labels remain indistinguishable -> complete.
    let (mut day_eq, mut views_eq) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_eq, &mut views_eq, FACTS_PROJ, "check", 15)?;
    rec_act(
        &mut day_eq,
        &mut views_eq,
        GREP_VIEW,
        "read:missing_detail",
        15,
    )?;
    rec_act(&mut day_eq, &mut views_eq, SLICE_OP, "check", 15)?;
    rec_act(
        &mut day_eq,
        &mut views_eq,
        GREP_RAW_VIEW,
        "read:missing_detail",
        15,
    )?;
    assert_eq!(status_of(day_eq, swap_first_two(&views_eq))?, "complete");
    Ok(())
}

#[test]
fn astra2_indivisible_single_complete_rejects_split_and_accepts_neighbors() -> TestResult {
    let lp15 = json!({"verify": {"calls": 2, "output_bytes": 15}, "drill": {"calls": 2, "output_bytes": 15}});
    let ld15 = json!({"other": {"calls": 2, "output_bytes": 15}, "forced": {"calls": 2, "output_bytes": 15}});
    let dr2 = json!({"grep_view": {"missing_detail": 2}});

    // Exact Astra #2: (2,1,10) + (2,1,20) vs (15, 15) -> inconsistent.
    let eff_bad = mk_day(
        json!({"grep_view": op_val(4, 2, 30)}),
        lp15.clone(),
        ld15.clone(),
        dr2.clone(),
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_bad, mk_two_kind_views((2, 1, 10), (2, 1, 20))?)?,
        "inconsistent"
    );

    // Mixed invalid neighbor: (2,2,10) + (2,1,20) vs (15, 15) still cannot place atomic 20 B -> inconsistent.
    let eff_mix_bad = mk_day(
        json!({"grep_view": op_val(4, 3, 30)}),
        lp15.clone(),
        ld15.clone(),
        dr2.clone(),
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_mix_bad, mk_two_kind_views((2, 2, 10), (2, 1, 20))?)?,
        "inconsistent"
    );

    // Valid equal neighbor: (2,1,15) + (2,1,15) vs (15, 15) -> complete.
    let eff_eq = mk_day(
        json!({"grep_view": op_val(4, 2, 30)}),
        lp15.clone(),
        ld15.clone(),
        dr2.clone(),
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_eq, mk_two_kind_views((2, 1, 15), (2, 1, 15))?)?,
        "complete"
    );

    // Valid mixed neighbors: (2,2,20)+(2,1,10) and (2,2,10)+(2,2,20) vs (15, 15) -> complete.
    let eff_mix1 = mk_day(
        json!({"grep_view": op_val(4, 3, 30)}),
        lp15.clone(),
        ld15.clone(),
        dr2.clone(),
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_mix1, mk_two_kind_views((2, 2, 20), (2, 1, 10))?)?,
        "complete"
    );
    let eff_mix2 = mk_day(
        json!({"grep_view": op_val(4, 4, 30)}),
        lp15,
        ld15,
        dr2.clone(),
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_mix2, mk_two_kind_views((2, 2, 10), (2, 2, 20))?)?,
        "complete"
    );

    // Zero-complete and zero-byte complete neighbors.
    let lp020 = json!({"verify": {"calls": 2, "output_bytes": 0}, "drill": {"calls": 2, "output_bytes": 20}});
    let ld020 = json!({"other": {"calls": 2, "output_bytes": 0}, "forced": {"calls": 2, "output_bytes": 20}});
    let eff_z_ok = mk_day(
        json!({"grep_view": op_val(4, 1, 20)}),
        lp020.clone(),
        ld020.clone(),
        dr2.clone(),
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_z_ok, mk_two_kind_views((2, 0, 0), (2, 1, 20))?)?,
        "complete"
    );
    let eff_zb_ok = mk_day(
        json!({"grep_view": op_val(4, 2, 20)}),
        lp020,
        ld020,
        dr2.clone(),
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_zb_ok, mk_two_kind_views((2, 1, 0), (2, 1, 20))?)?,
        "complete"
    );

    let lp10 = json!({"verify": {"calls": 2, "output_bytes": 10}, "drill": {"calls": 2, "output_bytes": 10}});
    let ld10 = json!({"other": {"calls": 2, "output_bytes": 10}, "forced": {"calls": 2, "output_bytes": 10}});
    let eff_z_bad = mk_day(
        json!({"grep_view": op_val(4, 1, 20)}),
        lp10,
        ld10,
        dr2.clone(),
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_z_bad, mk_two_kind_views((2, 0, 0), (2, 1, 20))?)?,
        "inconsistent"
    );

    let lp00 = json!({"verify": {"calls": 2, "output_bytes": 0}, "drill": {"calls": 2, "output_bytes": 0}});
    let ld00 = json!({"other": {"calls": 2, "output_bytes": 0}, "forced": {"calls": 2, "output_bytes": 0}});
    let eff_all0 = mk_day(
        json!({"grep_view": op_val(4, 0, 0)}),
        lp00,
        ld00,
        dr2,
        json!({}),
    )?;
    assert_eq!(
        status_of(eff_all0, mk_two_kind_views((2, 0, 0), (2, 0, 0))?)?,
        "complete"
    );
    Ok(())
}

mod reachability;
