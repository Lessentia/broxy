use super::*;

#[test]
fn pre_failed_stderr_records_not_attempted_and_both_closed_notice_records_reader_closed()
-> Result<(), String> {
    let cases = [
        // --raw child wrote only to closed stderr (exit 47): no notice attempted.
        (
            None,
            Some(io::ErrorKind::BrokenPipe),
            true,
            false,
            47u8,
            47u8,
            RecoveryWrite::NotAttempted,
            1usize,
        ),
        // --raw child wrote only to full stderr (exit 47): no notice attempted, exit 2.
        (
            None,
            Some(io::ErrorKind::StorageFull),
            true,
            false,
            47u8,
            2u8,
            RecoveryWrite::NotAttempted,
            1usize,
        ),
        // Both streams closed, stderr already failed on child stderr before notice: not attempted.
        (
            Some(io::ErrorKind::BrokenPipe),
            Some(io::ErrorKind::BrokenPipe),
            true,
            false,
            47u8,
            47u8,
            RecoveryWrite::NotAttempted,
            1usize,
        ),
        // Both streams closed, stderr untouched before finish: notice attempt hits BrokenPipe -> ReaderClosed.
        (
            Some(io::ErrorKind::BrokenPipe),
            Some(io::ErrorKind::BrokenPipe),
            false,
            false,
            47u8,
            47u8,
            RecoveryWrite::ReaderClosed,
            1usize,
        ),
        // Pre-failed stderr before refusal receipt: refusal write skipped -> NotAttempted.
        (
            None,
            Some(io::ErrorKind::BrokenPipe),
            true,
            true,
            2u8,
            2u8,
            RecoveryWrite::NotAttempted,
            1usize,
        ),
    ];
    for (
        out_fail,
        err_fail,
        write_child_err,
        emit_refusal,
        biz,
        want_code,
        want_write,
        want_writes,
    ) in cases
    {
        let err_writes = Rc::new(Cell::new(0));
        let mut stdout = SpyWriter::with_fail(Rc::new(Cell::new(0)), out_fail);
        let mut stderr = SpyWriter::with_fail(Rc::clone(&err_writes), err_fail);
        let mut shell = ShellIo::new(&mut stdout, &mut stderr);
        shell.view = Some(agent::View::local());
        let mut call = run_call(IpcTermination::ExitCode(47))?;
        if emit_refusal {
            call.stage = Stage::InvalidUtf8;
            call.failure_reason = FailureReason::InvalidUtf8;
        }
        shell.pending = Some(call);
        shell.recovery.child = Some(ChildState::ExitNonzero(47));
        shell.recovery.finalize_ok_protection();
        if out_fail.is_some() {
            assert!(!shell.out_line(format_args!("child stdout")));
        }
        if write_child_err {
            shell.err_line(format_args!("child stderr"));
        }
        if emit_refusal {
            shell.recovery.record_refusal(
                Stage::InvalidUtf8,
                FailureReason::InvalidUtf8,
                OutputAvailability::RefusedNone,
            );
            shell.err_line(format_args!("broxy: refusal receipt"));
        }
        let mut seen = RecoveryObservation::NotApplicable;
        let code = shell.finish_with(ExitCode::from(biz), |event| {
            if let Event::Finished(c, ..) = event {
                seen = c.recovery;
            }
        });
        assert_eq!(code, ExitCode::from(want_code));
        assert_eq!(err_writes.get(), want_writes);
        let expected_trigger = if emit_refusal {
            RecoveryTrigger::Both
        } else {
            RecoveryTrigger::DeliveryLoss
        };
        assert_eq!(
            seen,
            RecoveryObservation::Recorded {
                trigger: expected_trigger,
                artifact: RecoveryArtifact::None,
                write: want_write,
            }
        );
    }
    Ok(())
}
