//! Coverage for the bounded agent selector beyond the paired cases.
use broxy_logzoom::{
    ExitOutcome, RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap,
};
use broxy_vault::{RefHandle, RefKind};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn agent(body: String, map: LineMap) -> String {
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(body),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let text = tx.report(map, None, ReportMode::Agent);
    assert!(text.len() <= 16 * 1024);
    text
}

fn noise() -> String {
    "linking objects in target/debug/deps/project\n".repeat(430)
}

#[test]
fn tail_preserves_exact_coordinates_without_reprinting_an_admitted_head() -> Result {
    let marker = "waiting for the build cache lock to be released\n";
    let raw = format!(
        "{}error: cannot link executable\n{}",
        noise(),
        marker.repeat(3)
    );
    let out = agent(raw.clone(), LineMap::default());
    assert!(out.contains("L432..434 [x3] waiting"), "{out}");
    let gap = LineMap::new(vec![(433, 20)], 434)?;
    let out = agent(raw, gap);
    let tail = out
        .split("[TAIL]\n")
        .nth(1)
        .ok_or("missing tail")?
        .split("\n[")
        .next()
        .ok_or("empty tail")?;
    assert!(
        tail.contains("L432 ") && tail.contains("L453 ") && tail.contains("L454 "),
        "{tail}"
    );
    let out = agent(
        format!("{}error: cannot link executable\n", noise()),
        LineMap::default(),
    );
    assert_eq!(out.matches("cannot link executable").count(), 1, "{out}");
    Ok(())
}

#[test]
fn a_late_disagreement_keeps_whole_handles_and_utf8_on_both_sides() -> Result {
    let first = RefHandle::build(RefKind::Hash, "abcd0123", b"hash")?;
    let second = RefHandle::build(RefKind::Hash, "abcd0124", b"hash")?;
    for length in [105, 124, 145, 298] {
        let pad = "λ".repeat(length);
        let raw = format!(
            "{}assertion `left == right` failed\n  left: {pad}{}🦀\n right: {pad}{}🦀\n{}",
            noise(),
            first.as_str(),
            second.as_str(),
            noise()
        );
        let report = agent(raw, LineMap::default());
        for handle in [&first, &second] {
            assert!(report.contains(handle.as_str()), "{report}");
        }
        assert_eq!(report.matches("{{ref:").count(), 2, "{report}");
    }
    Ok(())
}

fn comparison(padding: usize, left: &str, right: &str) -> String {
    let pad = "x".repeat(padding);
    agent(
        format!(
            "{}assertion `left == right` failed\n  left: {pad}{left} suffix\n  right: {pad}{right} suffix\n{}",
            noise(),
            noise()
        ),
        LineMap::default(),
    )
}

#[test]
fn disagreement_inside_long_passports_keeps_complete_handles() -> Result {
    let passport = |end| RefHandle::parse(&format!("{{{{ref:sha_abcd|{}{end}}}}}", "a".repeat(59)));
    let first = passport('1')?;
    let second = passport('2')?;
    assert_eq!(first.as_str().len(), 77);
    let report = comparison(153, first.as_str(), second.as_str());
    for handle in [&first, &second] {
        assert!(report.contains(handle.as_str()), "{report}");
    }
    assert_eq!(report.matches("{{ref:").count(), 2, "{report}");
    Ok(())
}

#[test]
fn comparison_uses_both_safe_cuts_even_with_unequal_labels() {
    for (padding, left, right) in [(226, "🦀", "🧪"), (228, "A", "B")] {
        let report = comparison(padding, left, right);
        assert!(report.contains(&format!("{left} suffix")), "{report}");
        assert!(report.contains(&format!("{right} suffix")), "{report}");
    }
}

#[test]
fn a_partially_visible_exit_code_is_preserved_in_full() {
    let raw = format!(
        "{}ERROR {} exit_code=127 log={}\n{}",
        noise(),
        "a".repeat(218),
        "b".repeat(400),
        noise()
    );
    let report = agent(raw, LineMap::default());
    assert!(report.contains("exit_code=127"), "{report}");
}

#[test]
fn cargo_keeps_the_indented_cause_above_the_context_budget() {
    let mut raw = String::from(
        "error: failed to run custom build command for `parser`\n\nCaused by:\n  process didn't exit successfully: `build-script` (exit status: 101)\n",
    );
    for letter in 'a'..='z' {
        raw.push_str(&format!(
            "error: missing dependency {letter} {}\n",
            "z".repeat(190)
        ));
    }
    raw.push_str(&noise());
    let report = agent(raw, LineMap::default());
    assert!(report.contains("Caused by:"), "{report}");
    assert!(report.contains("exit status: 101"), "{report}");
}

#[test]
fn cargo_cause_without_a_colon_is_captured_only_when_contiguous() -> Result {
    let raw = format!(
        "error: failed to run custom build command for `parser`\n\nCaused by:\n  executable not found on PATH\n{}",
        noise()
    );
    let gap = LineMap::new(vec![(4, 2)], raw.lines().count())?;
    assert!(!agent(raw.clone(), gap).contains("executable not found"));
    let report = agent(raw, LineMap::default());
    assert!(report.contains("executable not found on PATH"), "{report}");
    Ok(())
}

#[test]
fn folded_tail_uses_the_same_cr_trimming_as_individual_rows() {
    let row = format!("{}\r\r\n", "z".repeat(240));
    let report = agent(format!("{}{}", noise(), row.repeat(3)), LineMap::default());
    assert!(
        report.contains(&format!("L431..433 [x3] {}\n", "z".repeat(240))),
        "{report}"
    );
}

#[test]
fn late_json_result_does_not_displace_a_more_specific_cause() {
    let raw = format!(
        "{}{{\"level\":\"error\",\"args\":\"{}\",\"exit_code\":42,\"failed\":3}}\n{}",
        noise(),
        "a".repeat(700),
        noise()
    );
    let report = agent(raw, LineMap::default());
    assert!(report.contains("\"exit_code\":42,\"failed\":3"), "{report}");
    let raw = format!(
        "{}ERROR {} exit_code=42 {} detail=unsupported-format\n{}",
        noise(),
        "a".repeat(510),
        "b".repeat(450),
        noise()
    );
    let report = agent(raw, LineMap::default());
    assert!(report.contains("detail=unsupported-format"), "{report}");
}
