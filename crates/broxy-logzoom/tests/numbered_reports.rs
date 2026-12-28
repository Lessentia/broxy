//! Numbered series are a presentation of retained evidence, never a capture policy.
use broxy_logzoom::{
    ExitOutcome, LogStore, LogStoreConfig, RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::LineMap,
};
use broxy_vault::{RefHandle, RefKind};

type Result = std::result::Result<(), Box<dyn std::error::Error>>;
const NOTICE: &str = "numbered sequence";

fn transcript(text: String) -> RedactedTranscript {
    RedactedTranscript {
        capture: TranscriptCapture::Combined(text),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    }
}

fn series() -> String {
    (1..=620)
        .map(|i| format!("E       assert case_{i:04}_actual == {i}\ntests/test_batch_{i:04}.py:12: AssertionError\n"))
        .collect()
}

#[test]
fn numbered_assertions_retain_precise_evidence() -> Result {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "a100000000000001", b"log")?;
    let key = handle.as_str().to_owned();
    let raw = series();
    let report = transcript(raw.clone()).report_partial_stored(
        LineMap::default(),
        0,
        Some((&mut store, handle, 1)),
        ReportMode::Agent,
    );
    assert_eq!(
        report.log_ref.as_ref().map(RefHandle::as_str),
        Some(key.as_str())
    );
    assert!(report.text.contains(&key));
    assert!(report.text.contains(NOTICE), "{}", report.text.len());
    assert!(report.text.contains("unique_errors=620"));
    assert!(report.text.contains("618 omitted error blocks, L3..1238"));
    assert!(report.text.contains("case_0001_actual == 1"));
    assert!(report.text.contains("case_0620_actual == 620"));
    assert!(!report.text.contains("case_0311_actual"));
    assert!(report.text.len() <= 1024);
    for (i, line) in raw.lines().enumerate() {
        let n = i + 1;
        assert_eq!(store.slice_at(&key, n, n, 2)?, format!("{n}: {line}\n"));
    }
    let hits = store.grep_at(&key, "case_0311_actual", 5, 2)?;
    assert_eq!(
        hits.iter().map(|hit| hit.line_number).collect::<Vec<_>>(),
        [621]
    );
    Ok(())
}

#[test]
fn numbered_compiler_diagnostics_keep_locations_and_stop_on_outliers() -> Result {
    let raw: String = (1..=500)
        .map(|i| {
            format!("error[E0308]: mismatched types in unit_{i:04}\n  --> src/mod_{i:04}.rs:10:5\n")
        })
        .collect();
    let mut store = LogStore::new();
    for (input, compact) in [
        (raw.clone(), true),
        (raw.replace("unit_0065", "broken_0065"), false),
        (raw.replace("mod_0250", "mod_8250"), false),
        (raw.replace("unit_0499", "unit_00499"), false),
        (raw.replace("mod_0499", "mod_0499-extra"), false),
        (raw.replace("unit_0250", "unit_18446744073709551616"), false),
        (
            raw.replace("src/", &format!("src/{}/", "x".repeat(241))),
            false,
        ),
        (raw.replace("unit_0500", "unit_0001"), false),
        (raw.replace("unit_0100", "unit_0100… [line clipped]"), false),
        (format!("{raw}unrelated conclusion\n"), false),
    ] {
        let handle = RefHandle::build(RefKind::Log, "a100000000000002", b"log")?;
        let report = transcript(input).report(
            LineMap::default(),
            Some((&mut store, handle, 1)),
            ReportMode::Agent,
        );
        assert_eq!(report.contains(NOTICE), compact, "{}", report.len());
        if compact {
            assert!(report.contains("498 omitted error blocks, L3..998"));
            assert!(report.contains("mod_0001.rs:10:5"));
            assert!(report.contains("mod_0500.rs:10:5"));
        } else {
            assert!(report.contains("unit_0002"));
        }
        assert!(report.len() <= 16 * 1024);
    }
    Ok(())
}

#[test]
fn keep_small_series_separate_streams_and_scrubbed_lines_on_the_ordinary_path() -> Result {
    let mut store = LogStore::new();
    let stderr = RedactedTranscript {
        capture: TranscriptCapture::Separated {
            stdout: String::new(),
            stderr: series(),
        },
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let small = series().lines().take(40).collect::<Vec<_>>().join("\n");
    let private = series().replace("AssertionError", "AssertionError tenant=example.test");
    for (kind, tx) in [
        ("small", transcript(small)),
        ("stderr", stderr),
        ("scrubbed", transcript(private)),
    ] {
        let handle = RefHandle::build(RefKind::Log, "a100000000000005", b"log")?;
        let report = tx.report(
            LineMap::default(),
            Some((&mut store, handle, 1)),
            ReportMode::Agent,
        );
        assert!(!report.contains(NOTICE));
        assert!(!report.contains("example.test"));
        assert!(report.contains("case_0002"), "{kind}");
    }
    Ok(())
}

#[test]
fn incomplete_or_unavailable_logs_never_use_a_numbered_range() -> Result {
    let tx = transcript(series());
    let offline = tx.report(LineMap::default(), None, ReportMode::Agent);
    assert!(!offline.contains(NOTICE));
    assert!(offline.contains("case_0065"));
    for config in [
        LogStoreConfig {
            max_total_bytes: 9_999,
            ..LogStoreConfig::default()
        },
        LogStoreConfig {
            max_entries: 0,
            ..LogStoreConfig::default()
        },
        LogStoreConfig {
            ttl_ms: 0,
            ..LogStoreConfig::default()
        },
    ] {
        let mut store = LogStore::with_config(config);
        let handle = RefHandle::build(RefKind::Log, "a100000000000003", b"log")?;
        let report = tx.report(
            LineMap::default(),
            Some((&mut store, handle, 1)),
            ReportMode::Agent,
        );
        assert!(!report.contains(NOTICE));
        assert!(report.contains("case_0065"));
    }
    for (mode, map, omitted, truncated) in [
        (ReportMode::Plain, LineMap::default(), 0, false),
        (ReportMode::Triage, LineMap::default(), 0, false),
        (
            ReportMode::Agent,
            LineMap::new(vec![(301, 2)], 1240)?,
            0,
            false,
        ),
        (ReportMode::Agent, LineMap::default(), 1, false),
        (ReportMode::Agent, LineMap::default(), 0, true),
    ] {
        let mut store = LogStore::new();
        let mut tx = transcript(series());
        tx.truncated = truncated;
        let handle = RefHandle::build(RefKind::Log, "a100000000000004", b"log")?;
        let report = tx.report_partial(map, omitted, Some((&mut store, handle, 1)), mode);
        assert!(!report.contains(NOTICE));
    }
    Ok(())
}
