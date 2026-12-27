use super::*;

#[test]
fn exit_zero_filter_refusal_and_stderr_fault_record_both_causes_without_double_counting()
-> Result<(), String> {
    use crate::domain::{
        args,
        efficiency::{Day, FailureReason, History, Labels, ReasonDay, ReasonHistory, Stage},
    };
    let mut stderr = Script::new(0, 1, Failure::Storage);
    let mut shell = ShellIo::new(io::sink(), &mut stderr);
    let cmd = args::parse(["run", "--", "cat", "bad"].into_iter().map(Into::into))?;
    let mut call = Call::start(&cmd, Labels::parse("initial", "", "")).ok_or("call")?;
    call.terminated(broxy_proxy::IpcTermination::Success);
    call.stage = Stage::Redaction;
    call.failure_reason = FailureReason::MalformedJson;
    shell.pending = Some(call);
    shell.err_line(format_args!(
        "broxy: child status 0, output presentation refused"
    ));
    let mut day = Day::default();
    let mut reason_day = ReasonDay::default();
    let status = shell.finish_with(ExitCode::from(2), |event| {
        if let Event::Finished(ref c, delivery, _, _) = event {
            reason_day.observe(c, delivery);
        }
        day.record(event);
    });
    assert_eq!(status, ExitCode::from(2));
    let report = Day::report_with_reasons(
        &History::from([(1, day)]),
        &ReasonHistory::from([(1, reason_day)]),
        1,
        7,
    );
    let json = serde_json::to_value(report).map_err(|e| e.to_string())?;
    assert_eq!(json["counts"]["operations"]["run"]["calls"], 1);
    assert_eq!(json["counts"]["child_zero_and_output_failed"], 1);
    assert_eq!(json["reasons"]["failed_calls"], 1);
    assert_eq!(json["reasons"]["child_zero_calls"], 1);
    assert_eq!(
        json["reasons"]["child_zero_failure_reasons"]["malformed_json"],
        1
    );
    assert_eq!(
        json["reasons"]["child_zero_failure_reasons"]["delivery_write_fault"],
        1
    );
    assert_eq!(json["metrics"]["child_zero_protection_refusals"], 1);
    assert_eq!(json["metrics"]["child_zero_delivery_losses"], 1);
    assert_eq!(json["metrics"]["child_zero_unattributed"], 0);
    assert_eq!(json["metrics"]["reasons_status"], "complete");
    Ok(())
}
