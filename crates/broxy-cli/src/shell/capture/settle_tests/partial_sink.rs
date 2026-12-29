use super::{
    ChildState, ChildStop, FailureReason, OutputAvailability, RefusalReceipt, Stage,
    format_refusal_with_stop,
};
use crate::shell::io::{OutputStream, ShellIo, Terminal};
use std::io::{self, Write};

struct PartialSink {
    limit: usize,
    written: usize,
    err_kind: io::ErrorKind,
    interrupt_once: bool,
}

impl Write for PartialSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if std::mem::take(&mut self.interrupt_once) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let room = self.limit.saturating_sub(self.written);
        if room == 0 {
            return Err(self.err_kind.into());
        }
        let n = buf.len().min(room);
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn shell_io_counts_exact_written_bytes_across_faults_without_telemetry() {
    let mut full = PartialSink {
        limit: 0,
        written: 0,
        err_kind: io::ErrorKind::StorageFull,
        interrupt_once: false,
    };
    let mut partial_err = PartialSink {
        limit: 11,
        written: 0,
        err_kind: io::ErrorKind::BrokenPipe,
        interrupt_once: true,
    };
    let mut shell = ShellIo::new(&mut full, &mut partial_err);
    assert!(shell.pending.is_none());
    assert!(!shell.out(format_args!("{}", "a".repeat(22_500))));
    shell.err(format_args!("0123456789abcdefghij"));
    assert_eq!(shell.written_bytes(OutputStream::Stdout), 0);
    assert_eq!(shell.written_bytes(OutputStream::Stderr), 11);
    let _ = shell.finish(std::process::ExitCode::SUCCESS);

    let fmt = |prefix: &str, availability| {
        format_refusal_with_stop(
            &RefusalReceipt {
                prefix: prefix.into(),
                child: ChildState::ExitZero,
                code: 0,
                include_status_in_parens: true,
                stage: Stage::InvalidUtf8,
                reason: FailureReason::InvalidUtf8,
                availability,
                safe_summary_json: None,
                include_description: false,
            },
            ChildStop::NotRequested,
        )
    };
    let both = fmt(
        "capture refused",
        OutputAvailability::PartialRawStream {
            stdout_bytes: 22_500,
            stderr_bytes: 11,
        },
    );
    let both_alt = fmt(
        "capture refused",
        OutputAvailability::PartialRawStream {
            stdout_bytes: 1,
            stderr_bytes: 999,
        },
    );
    assert_eq!(both, both_alt);
    assert!(
        both.contains("output=partial_stream") && both.contains("stream=both, safe_summary=none")
    );
    assert!(!both.contains("emitted_bytes"), "{both}");

    let triage_a = fmt(
        "non-UTF-8 child output",
        OutputAvailability::SafeTriage {
            prefix_lines: Some(1),
        },
    );
    let triage_b = fmt(
        "non-UTF-8 child output",
        OutputAvailability::SafeTriage {
            prefix_lines: Some(42),
        },
    );
    assert_eq!(triage_a, triage_b);
    assert!(
        triage_a.contains("output=partial_safe_summary")
            && triage_a.contains("safe_summary=triage_prefix")
    );
    assert!(
        !triage_a.contains("safe_prefix_lines") && !triage_a.contains("42"),
        "{triage_a}"
    );
    let fallback = fmt(
        "non-UTF-8 child output",
        OutputAvailability::SafeTriage { prefix_lines: None },
    );
    assert!(
        fallback.contains("output=partial_safe_summary")
            && fallback.contains("safe_summary=triage_fallback")
    );
    assert!(!fallback.contains("safe_prefix_lines"), "{fallback}");
    let empty_triage = fmt(
        "non-UTF-8 child output",
        OutputAvailability::SafeTriage {
            prefix_lines: Some(0),
        },
    );
    assert!(
        empty_triage.contains("output=refused_none") && empty_triage.contains("safe_summary=none")
    );
}
