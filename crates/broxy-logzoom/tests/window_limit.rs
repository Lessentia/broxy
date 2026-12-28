//! A full middle window must still finish the last diagnostic and preserve tail coordinates.

use broxy_logzoom::{
    CommandLogInput, DigestConfig, ExitOutcome, build_command_digest,
    domain::window::{CAPTURE_BYTES, Window},
};

fn check_middle(kept: &str, omitted: &str) {
    let padding = format!("{}\n", "p".repeat(1023));
    let head = padding.repeat(CAPTURE_BYTES * 3 / 8 / padding.len());
    let tail = head.replacen("pppppp", "ERROR ", 1);
    let mut window = Window::default();
    for part in [&head, kept, omitted, &tail] {
        window.push(part);
    }
    let (text, jumps) = window.finish();
    let tail_row = head.lines().count() + kept.lines().count() + 1;
    assert!(text == format!("{head}{kept}{tail}"));
    assert_eq!(jumps, [(tail_row, omitted.lines().count())]);
}

#[test]
fn last_block_keeps_continuations_beyond_the_plain_follow_up_limit() {
    let mut kept = String::new();
    for i in 0..511 {
        kept.push_str(&format!("ERROR example {i} failed\n"));
    }
    kept.push_str("error[E0308]: mismatched types\n --> src/lib.rs:42:9\n");
    kept.push_str("  | first\n  | second\n  | third\n  | fourth\n");
    check_middle(&kept, "ordinary line\nERROR beyond limit\n");
}

#[test]
fn an_error_is_never_a_plain_follow_up_when_full() {
    let mut kept = String::new();
    for i in 0..512 {
        kept.push_str(&format!("ERROR example {i} failed\n"));
    }
    kept.push_str("first detail\nsecond detail\n");
    check_middle(&kept, "ERROR beyond limit\nunrelated line\n");
    kept.push_str("third detail\n");
    check_middle(&kept, "fourth detail\nERROR beyond limit\n");
}

#[test]
fn success_status_does_not_hide_a_different_diagnostic() {
    for message in [
        "status=200 subcommand not found",
        "status=200 磁盘ENOENT",
        "status: 302 subcommand not found",
        "status: 302 磁盘ENOENT",
    ] {
        let input = CommandLogInput {
            stdout: format!("before\n{message}\nafter\n"),
            stderr: String::new(),
            outcome: ExitOutcome::ExitCode(1),
        };
        let out = build_command_digest(&input, "synthetic", &DigestConfig::default());
        assert_eq!(out.unique_errors, 1, "{message}");
        assert!(out.digest.contains(message));
    }
}
