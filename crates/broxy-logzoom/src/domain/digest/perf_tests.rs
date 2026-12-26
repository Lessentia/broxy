//! Equivalence and stress tests for digest salience, causal dedup, and Agent budget allocation.

use super::salience::{
    SpanKind, format_gap_marker, gap_marker_len, measure_span_with_gaps, render_span_with_gaps,
};
use super::{DigestConfig, build_digest_from_cleaned};
use crate::domain::command::{ExitOutcome, RedactedTranscript, ReportMode, TranscriptCapture};
use crate::domain::window::{LineMap, Window};

#[test]
fn salience_gap_marker_len_matches_format_and_render_byte_for_byte() {
    let counts = [1usize, 9, 10, 99, 100, 9999];
    let starts = [1usize, 9, 10, 99, 100, 999, 9999, 10000];
    for kind in [SpanKind::Before, SpanKind::Trace] {
        for count in counts {
            for start in starts {
                let single = format_gap_marker(kind, count, start, start);
                assert_eq!(gap_marker_len(kind, count, start, start), single.len());
                let last = start + count - 1;
                let ranged = format_gap_marker(kind, count, start, last);
                assert_eq!(gap_marker_len(kind, count, start, last), ranged.len());
            }
        }
    }

    let map = LineMap::default();
    for kind in [SpanKind::Before, SpanKind::Trace] {
        for gap in counts {
            let entries: Vec<(usize, String)> = (0..gap + 2)
                .map(|idx| {
                    (
                        idx,
                        format!("  context line {idx} with enough text to exceed marker\n"),
                    )
                })
                .collect();
            let mut keep = vec![false; entries.len()];
            if let Some(first) = keep.first_mut() {
                *first = true;
            }
            if let Some(last) = keep.last_mut() {
                *last = true;
            }
            let measured = measure_span_with_gaps(&map, kind, &entries, &keep);
            let mut rendered = String::new();
            render_span_with_gaps(&map, kind, &entries, &keep, &mut rendered);
            assert_eq!(measured, rendered.len(), "mismatch for gap={gap}");
        }

        // Also check short omitted lines where raw bytes <= marker_len emit verbatim.
        let short_entries: Vec<(usize, String)> = (0..6)
            .map(|idx| (idx, format!("  {idx}\n")))
            .collect();
        let short_keep = [true, false, false, true, false, true];
        let measured = measure_span_with_gaps(&map, kind, &short_entries, &short_keep);
        let mut rendered = String::new();
        render_span_with_gaps(&map, kind, &short_entries, &short_keep, &mut rendered);
        assert_eq!(measured, rendered.len(), "short raw-bypass mismatch");
    }
}

#[test]
fn agent_digest_10k_unique_errors_respects_budget_and_exact_omitted_notice() {
    let total_errors = 10_000usize;
    let mut raw = String::with_capacity(total_errors * 42);
    for idx in 1..=total_errors {
        raw.push_str(&format!("ERROR unique_code_{idx:05} subsystem_alpha\n"));
    }

    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let report = transcript.report(LineMap::default(), None, ReportMode::Agent);

    assert!(
        report.len() <= 16 * 1024,
        "Agent report exceeded 16 KiB: {} bytes",
        report.len()
    );
    assert!(report.contains("unique_errors=10000"));
    assert!(report.contains("[ERRORS]\n"));

    let admitted_lines: Vec<usize> = report
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix('L')?;
            let (num, after) = rest.split_once(" [occurrences=1] ERROR unique_code_")?;
            if after.is_empty() {
                return None;
            }
            num.parse::<usize>().ok()
        })
        .collect();
    assert!(!admitted_lines.is_empty());
    let expected_omitted = total_errors - admitted_lines.len();
    assert!(expected_omitted > 9_000);

    let first_omitted = (1..=total_errors)
        .find(|n| !admitted_lines.contains(n))
        .unwrap_or(0);
    let last_omitted = (1..=total_errors)
        .rfind(|n| !admitted_lines.contains(n))
        .unwrap_or(0);
    let expected_notice = format!(
        "... (+{expected_omitted} omitted error blocks, L{first_omitted}..{last_omitted})\n"
    );
    assert!(
        report.contains(&expected_notice),
        "expected exact omitted notice {expected_notice:?} in report"
    );
}

#[test]
fn fifty_thousand_http_200_info_lines_preserve_both_real_errors() {
    let total_info = 50_000usize;
    let err_one = "ERROR upstream gateway status=503 unavailable\n";
    let err_two = "RuntimeError: ledger balance invariant violated\n";
    let mut raw = String::with_capacity((total_info + 2) * 64);

    for idx in 0..total_info {
        if idx == 12_345 {
            raw.push_str(err_one);
        } else if idx == 37_654 {
            raw.push_str(err_two);
        }
        raw.push_str(&format!(
            "INFO 2026-01-01T00:00:00Z worker={} latency=12ms status=200 ok\n",
            idx % 8
        ));
    }

    let digest = build_digest_from_cleaned(&raw, "", &DigestConfig::default());
    assert_eq!(digest.unique_errors, 2);
    assert!(digest.digest.contains("status=503 unavailable"));
    assert!(digest.digest.contains("RuntimeError: ledger balance invariant violated"));

    let mut win = Window::default();
    win.push(&raw);
    let (captured, jumps) = win.finish();
    assert!(captured.contains("status=503 unavailable"));
    assert!(captured.contains("RuntimeError: ledger balance invariant violated"));
    let captured_rows = captured.lines().count();
    let map = LineMap::new(jumps, captured_rows);
    assert!(map.is_ok(), "window LineMap must remain valid");
    if let Ok(line_map) = map {
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(captured),
            outcome: ExitOutcome::ExitCode(1),
            truncated: false,
        };
        let report = transcript.report(line_map, None, ReportMode::Agent);
        assert!(report.len() <= 16 * 1024);
        assert!(report.contains("status=503 unavailable"));
        assert!(report.contains("RuntimeError: ledger balance invariant violated"));
    }
}

#[test]
fn causal_dedup_repeated_errors_preserves_counts_and_priority() {
    let mut raw = String::with_capacity(2_001 * 32);
    for _ in 0..2_000 {
        raw.push_str("HTTP/1.1 503 Service Unavailable\n");
    }
    raw.push_str("RuntimeError: root cause crash\n");

    let digest = build_digest_from_cleaned(&raw, "", &DigestConfig::default());
    assert_eq!(digest.unique_errors, 2);
    assert!(digest.digest.contains("[occurrences=2000] HTTP/1.1 503 Service Unavailable"));
    assert!(digest.digest.contains("[occurrences=1] RuntimeError: root cause crash"));
}
