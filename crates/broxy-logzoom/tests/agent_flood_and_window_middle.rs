//! Held-out integration and property tests for PR-10WH-44:
//! - Group A: Compact `DrillAccess::StoredRef` first responses on 500–1000 error storms,
//!   two-phase root-cause preservation, Python traceback family separation, `compact_online`
//!   bypass, offline/plain/small-family controls, and privacy/budget properties.
//! - Group B: Universal middle-evidence recovery in `Window` across 620 KiB–1.5 MiB streams:
//!   10k unique pytest `PASSED` lines + middle failure, rare non-error structural/metric/handle
//!   anomalies at 45%–55%, 600 HTTP 404 + middle `ValueError`, deep 30-frame traceback + Rust/Go
//!   preceding context, `70_000 × "building\n"` exact `70001..=70004` island regression, 5,000
//!   fully unique non-error adversarial lines, and `Window` property invariants.

use broxy_logzoom::{
    DigestConfig, ExitOutcome, LogStore, RedactedTranscript, ReportMode, TranscriptCapture,
    build_digest,
    domain::window::{CAPTURE_BYTES, LineMap, Window},
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
type WindowCapture = (String, LineMap, Vec<(usize, usize)>);

const AGENT_BUDGET: usize = 16 * 1024;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

fn log_handle(seed: &str) -> Result<RefHandle> {
    Ok(RefHandle::build(RefKind::Log, seed, b"log")?)
}

fn report_stored(
    raw: String,
    outcome: ExitOutcome,
    seed: &str,
) -> Result<(String, LogStore, String)> {
    let mut store = LogStore::new();
    let handle = log_handle(seed)?;
    let key = handle.as_str().to_owned();
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw),
        outcome,
        truncated: false,
    };
    let report = tx.report(
        LineMap::default(),
        Some((&mut store, handle, 1)),
        ReportMode::Agent,
    );
    Ok((report, store, key))
}

fn capture_window(raw: &str) -> Result<WindowCapture> {
    let mut win = Window::default();
    win.push(raw);
    let (text, jumps) = win.finish();
    assert!(
        text.len() <= CAPTURE_BYTES,
        "Window exceeded CAPTURE_BYTES: {} > {CAPTURE_BYTES}",
        text.len()
    );
    assert!(
        jumps.len() <= 513,
        "Window jumps exceeded 513: {}",
        jumps.len()
    );
    let map = LineMap::new(jumps.clone(), text.lines().count())
        .map_err(|e| format!("invalid LineMap: {e}"))?;
    Ok((text, map, jumps))
}

fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn homogeneous_bg_line(idx: usize) -> String {
    format!(
        "2026-06-15T12:{:02}:{:02}Z INFO worker={} req_id=aa{:06x} item_{:05} status=200 latency=4ms errors=0 warnings=0 balance=1000 ok\n",
        (idx / 60) % 60,
        idx % 60,
        idx % 8,
        idx,
        idx
    )
}

#[test]
fn group_a_single_family_storms_compact_under_2kib_with_first_last_and_drill() -> Result {
    // 1. Pytest 620 assertion failures.
    let mut pytest = String::with_capacity(620 * 110);
    for i in 1..=620usize {
        pytest.push_str(&format!(
            "E       assert case_{i:04}_actual == {i}\ntests/test_batch_{i:04}.py:12: AssertionError\n"
        ));
    }
    let (py_out, mut py_store, py_key) =
        report_stored(pytest.clone(), ExitOutcome::ExitCode(1), "a100000000000001")?;
    println!(
        "STORM_PYTEST_620 raw={} stored_first={}",
        pytest.len(),
        py_out.len()
    );
    assert!(
        py_out.len() <= 2_048,
        "pytest 620 storm exceeded 2048 B: {} B\n{py_out}",
        py_out.len()
    );
    assert!(
        py_out.contains("case_0001_actual"),
        "missing first:\n{py_out}"
    );
    assert!(
        py_out.contains("case_0620_actual"),
        "missing last:\n{py_out}"
    );
    assert!(
        !py_out.contains("case_0311_actual"),
        "middle leaked into first:\n{py_out}"
    );
    assert!(
        py_out.contains("... (+618 omitted error blocks, L"),
        "{py_out}"
    );
    assert!(
        py_out.contains("... omitted by family: ASSERTION_FAILED +618 (L"),
        "{py_out}"
    );
    let py_hits = py_store.grep(&py_key, "case_0311_actual", 5)?;
    assert_eq!(py_hits.len(), 1);
    let py_line = py_hits[0].line_number;
    let py_slice = py_store.slice(&py_key, py_line, py_line + 1)?;
    assert!(py_slice.contains("case_0311_actual") && py_slice.contains("test_batch_0311.py"));

    // 2. Cargo 500 E0308 diagnostics.
    let mut cargo = String::with_capacity(500 * 96);
    for i in 1..=500usize {
        cargo.push_str(&format!(
            "error[E0308]: mismatched types in unit_{i:04}\n  --> src/mod_{i:04}.rs:10:5\n"
        ));
    }
    let (cg_out, mut cg_store, cg_key) = report_stored(
        cargo.clone(),
        ExitOutcome::ExitCode(101),
        "a100000000000002",
    )?;
    println!(
        "STORM_CARGO_500 raw={} stored_first={}",
        cargo.len(),
        cg_out.len()
    );
    assert!(
        cg_out.len() <= 2_048,
        "cargo 500 storm exceeded 2048 B: {} B\n{cg_out}",
        cg_out.len()
    );
    assert!(
        cg_out.contains("unit_0001") && cg_out.contains("unit_0500"),
        "{cg_out}"
    );
    assert!(!cg_out.contains("unit_0311"), "{cg_out}");
    assert!(
        cg_out.contains("... (+498 omitted error blocks, L"),
        "{cg_out}"
    );
    assert!(
        cg_out.contains("... omitted by family: E0308 +498 (L"),
        "{cg_out}"
    );
    let cg_hits = cg_store.grep(&cg_key, "unit_0311", 5)?;
    assert_eq!(cg_hits.len(), 1);
    let cg_slice = cg_store.slice(&cg_key, cg_hits[0].line_number, cg_hits[0].line_number + 1)?;
    assert!(cg_slice.contains("src/mod_0311.rs:10:5"));

    // 3. Go 620 test failures.
    let mut go = String::with_capacity(620 * 110);
    for i in 1..=620usize {
        go.push_str(&format!(
            "=== RUN   TestWorker{i:04}\n    worker_test.go:{i}: got mismatch_{i:04}\n--- FAIL: TestWorker{i:04} (0.01s)\n"
        ));
    }
    let (go_out, mut go_store, go_key) =
        report_stored(go.clone(), ExitOutcome::ExitCode(1), "a100000000000003")?;
    println!(
        "STORM_GO_620 raw={} stored_first={}",
        go.len(),
        go_out.len()
    );
    assert!(
        go_out.len() <= 2_048,
        "go 620 storm exceeded 2048 B: {} B\n{go_out}",
        go_out.len()
    );
    assert!(
        go_out.contains("TestWorker0001") && go_out.contains("TestWorker0620"),
        "{go_out}"
    );
    assert!(!go_out.contains("TestWorker0311"), "{go_out}");
    assert!(
        go_out.contains("... (+618 omitted error blocks, L"),
        "{go_out}"
    );
    assert!(
        go_out.contains("... omitted by family: TEST_FAILED +618 (L"),
        "{go_out}"
    );
    let go_hits = go_store.grep(&go_key, "mismatch_0311", 5)?;
    assert_eq!(go_hits.len(), 1);
    let go_slice = go_store.slice(&go_key, go_hits[0].line_number, go_hits[0].line_number + 1)?;
    assert!(go_slice.contains("TestWorker0311"));

    // 4. HTTP 1,000 downstream 503 errors.
    let mut http = String::with_capacity(1_000 * 64);
    for i in 1..=1_000usize {
        http.push_str(&format!(
            "WARN worker={i:04} upstream HTTP 503 shard_slot={i:04} retry_exhausted\n"
        ));
    }
    let (http_out, mut http_store, http_key) =
        report_stored(http.clone(), ExitOutcome::ExitCode(1), "a100000000000004")?;
    println!(
        "STORM_HTTP_1000 raw={} stored_first={}",
        http.len(),
        http_out.len()
    );
    assert!(
        http_out.len() <= 2_048,
        "http 1000 storm exceeded 2048 B: {} B\n{http_out}",
        http_out.len()
    );
    assert!(http_out.contains("shard_slot=0001") && http_out.contains("shard_slot=1000"));
    assert!(!http_out.contains("shard_slot=0311"));
    assert!(
        http_out.contains("... (+998 omitted error blocks, L"),
        "{http_out}"
    );
    assert!(
        http_out.contains("... omitted by family: HTTP_503 +998 (L"),
        "{http_out}"
    );
    let http_hits = http_store.grep(&http_key, "shard_slot=0311", 5)?;
    assert_eq!(http_hits.len(), 1);
    let http_slice = http_store.slice(
        &http_key,
        http_hits[0].line_number,
        http_hits[0].line_number,
    )?;
    assert!(http_slice.contains("shard_slot=0311"));

    // Verify omitted-by-family line obeys hard 256-byte limit in all 4 storms.
    for out in [&py_out, &cg_out, &go_out, &http_out] {
        let fam_line = out
            .lines()
            .find(|l| l.starts_with("... omitted by family: "))
            .ok_or("missing omitted by family line")?;
        assert!(fam_line.len() < 256, "fam_line len={}", fam_line.len());
    }
    Ok(())
}

#[test]
fn group_a_multi_family_mix_600_p0_plus_5_rare_root_causes_all_visible() -> Result {
    let mut raw = String::with_capacity(64_000);
    for i in 1..=600usize {
        raw.push_str(&format!(
            "E       assert batch_{i:04} == expected\ntests/t_{i:04}.py:9: AssertionError\n"
        ));
    }
    // 5 distinct rare root causes across priorities P1..P5.
    raw.push_str("error[E0308]: mismatched return in core_engine\n  --> src/engine.rs:55:9\n");
    raw.push_str("ERROR connect ECONNREFUSED on replica_socket_7\n");
    raw.push_str("ERROR invalid json document at offset_token_42\n");
    raw.push_str("WARN downstream gateway HTTP 504 stall_probe\n");
    raw.push_str("FATAL unrecoverable journal checksum divergence\n");

    let (out, _, _) = report_stored(raw, ExitOutcome::ExitCode(1), "a200000000000001")?;
    println!("MULTI_FAMILY_600_PLUS_5 stored_first={} B", out.len());
    assert!(
        out.len() <= 4_096,
        "unexpected bloat: {} B\n{out}",
        out.len()
    );
    for expected in [
        "batch_0001",
        "batch_0600",
        "mismatched return in core_engine",
        "ECONNREFUSED",
        "invalid json document",
        "HTTP 504",
        "unrecoverable journal checksum divergence",
        "omitted by family: ASSERTION_FAILED +598",
    ] {
        assert!(out.contains(expected), "missing `{expected}` in:\n{out}");
    }
    Ok(())
}

#[test]
fn group_a_python_tracebacks_separate_assertion_vs_key_and_value_errors() -> Result {
    let mut raw = String::with_capacity(32_000);
    for i in 1..=120usize {
        raw.push_str(&format!(
            concat!(
                "Traceback (most recent call last):\n",
                "  File \"src/checks.py\", line {}, in check_batch\n",
                "    assert row_{i:03} == expected\n",
                "AssertionError: mismatch in batch {i:03}\n",
            ),
            10 + (i % 40),
            i = i
        ));
    }
    raw.push_str(concat!(
        "Traceback (most recent call last):\n",
        "  File \"src/parser.py\", line 71, in parse_rate\n",
        "    return Decimal(raw)\n",
        "ValueError: negative_precision_root_cause\n",
        "Traceback (most recent call last):\n",
        "  File \"src/routing.py\", line 29, in select_shard\n",
        "    return table[shard]\n",
        "KeyError: 'shard_lookup_root_cause'\n",
    ));

    let (out, _, _) = report_stored(raw, ExitOutcome::ExitCode(1), "a300000000000001")?;
    println!("TRACEBACK_SEPARATION stored_first={} B", out.len());
    assert!(out.len() <= 3_072, "too large: {} B\n{out}", out.len());
    for expected in [
        "mismatch in batch 001",
        "mismatch in batch 120",
        "ValueError: negative_precision_root_cause",
        "KeyError: 'shard_lookup_root_cause'",
        "omitted by family: ASSERTION_FAILED +118",
    ] {
        assert!(out.contains(expected), "missing `{expected}` in:\n{out}");
    }
    assert!(
        !out.contains("mismatch in batch 060"),
        "middle leaked:\n{out}"
    );
    Ok(())
}

#[test]
fn group_a_compact_online_bypass_on_200kb_passed_plus_250_failed() -> Result {
    let mut raw = String::with_capacity(240_000);
    for i in 1..=3_600usize {
        raw.push_str(&format!(
            "tests/test_module_{:02}.py::test_behavior_{i:04} PASSED [{:3}%]\n",
            i % 25,
            (i * 100) / 3_850
        ));
    }
    for i in 1..=250usize {
        raw.push_str(&format!(
            "FAILED tests/test_fail_{i:03}.py::test_case_{i:03} - AssertionError: delta_{i:03}\n"
        ));
    }
    assert!(raw.len() > 200 * 1024, "fixture too small: {}", raw.len());

    let (out, mut store, key) =
        report_stored(raw.clone(), ExitOutcome::ExitCode(1), "a400000000000001")?;
    println!(
        "COMPACT_BYPASS_200K_250FAIL raw={} stored_first={}",
        raw.len(),
        out.len()
    );
    assert!(
        out.len() <= 2_048,
        "bypass failed to stay <= 2 KiB: {} B\n{out}",
        out.len()
    );
    assert!(
        out.contains("[ERRORS]\n"),
        "expected digest fallback:\n{out}"
    );
    assert!(
        out.contains("test_case_001") && out.contains("test_case_250"),
        "{out}"
    );
    assert!(out.contains("... omitted by family: "), "{out}");
    let hit = store.grep(&key, "delta_125", 5)?;
    assert_eq!(hit.len(), 1);

    // Control: 200 KiB PASSED + only 2 FAILED lines stays in compact_online.
    let mut small_fail = String::with_capacity(210_000);
    for i in 1..=3_600usize {
        small_fail.push_str(&format!(
            "tests/test_module_{:02}.py::test_behavior_{i:04} PASSED [{:3}%]\n",
            i % 25,
            (i * 100) / 3_602
        ));
    }
    small_fail.push_str("FAILED tests/test_one.py::test_a - AssertionError: one\n");
    small_fail.push_str("FAILED tests/test_two.py::test_b - AssertionError: two\n");
    let (ctrl_out, _, _) = report_stored(small_fail, ExitOutcome::ExitCode(1), "a400000000000002")?;
    assert!(
        ctrl_out.contains("folded=3600"),
        "control left compact_online:\n{ctrl_out}"
    );
    assert!(ctrl_out.contains("test_a") && ctrl_out.contains("test_b"));
    Ok(())
}

#[test]
fn group_a_offline_plain_and_small_family_controls_stay_intact() -> Result {
    let mut storm = String::with_capacity(32_000);
    for i in 1..=500usize {
        storm.push_str(&format!(
            "WARN worker={i:04} upstream HTTP 503 slot={i:04}\n"
        ));
    }

    // 1. Offline Agent (store = None) keeps legacy full-budget admission without family summary.
    let offline_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(storm.clone()),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let offline = offline_tx.report(LineMap::default(), None, ReportMode::Agent);
    assert!(offline.len() <= AGENT_BUDGET);
    assert!(
        offline.len() > 10_000,
        "offline unexpectedly shrunk to {} B",
        offline.len()
    );
    assert!(
        !offline.contains("... omitted by family:"),
        "offline emitted StoredRef family line:\n{offline}"
    );

    // 2. Plain mode remains untouched and emits all 500 errors.
    let plain_handle = log_handle("a500000000000000")?;
    let plain = build_digest(&storm, plain_handle.as_str(), &DigestConfig::default());
    assert_eq!(plain.unique_errors, 500);
    assert!(plain.digest.contains("slot=0250"));

    // 3. Small families (<= 6 blocks each) admit 100% inline under StoredRef.
    let mut small = "artifact step_0001 checksum_ok payload_0123456789abcdef\n".repeat(350);
    for i in 1..=6usize {
        small.push_str(&format!(
            "error[E0308]: mismatched types small_{i}\n  --> src/s_{i}.rs:4:1\n"
        ));
    }
    for i in 1..=6usize {
        small.push_str(&format!("WARN small_http_{i} upstream HTTP 503\n"));
    }
    let (small_out, _, _) = report_stored(small, ExitOutcome::ExitCode(101), "a500000000000001")?;
    assert!(!small_out.contains("omitted error block"), "{small_out}");
    for i in 1..=6usize {
        assert!(small_out.contains(&format!("small_{i}")), "{small_out}");
        assert!(
            small_out.contains(&format!("small_http_{i}")),
            "{small_out}"
        );
    }
    Ok(())
}

#[test]
fn group_b_pytest_10k_unique_passed_plus_middle_failure_block() -> Result {
    let mut raw = String::with_capacity(680_000);
    for i in 1..=5_000usize {
        raw.push_str(&format!(
            "tests/suite_{:02}/test_unit_{i:05}.py::test_case_alpha_{i:05} PASSED [{:3}%]\n",
            i % 40,
            (i * 100) / 10_001
        ));
    }
    raw.push_str(concat!(
        "____________________________ test_reconcile_ledger _____________________________\n\n",
        "    def test_reconcile_ledger():\n",
        ">       assert compute_delta(batch) == 0\n",
        "E       assert -17 == 0\n\n",
        "tests/test_ledger.py:44: AssertionError\n",
    ));
    for i in 5_001..=10_000usize {
        raw.push_str(&format!(
            "tests/suite_{:02}/test_unit_{i:05}.py::test_case_alpha_{i:05} PASSED [{:3}%]\n",
            i % 40,
            (i * 100) / 10_001
        ));
    }
    assert!(raw.len() >= 620 * 1024, "len={}", raw.len());

    let (captured, map, _) = capture_window(&raw)?;
    for needle in [
        "test_reconcile_ledger",
        ">       assert compute_delta(batch) == 0",
        "E       assert -17 == 0",
        "tests/test_ledger.py:44: AssertionError",
    ] {
        assert!(captured.contains(needle), "Window dropped `{needle}`");
    }

    let mut store = LogStore::new();
    let handle = log_handle("b100000000000001")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(captured),
        outcome: ExitOutcome::ExitCode(1),
        truncated: true,
    };
    let agent = tx.report(map, Some((&mut store, handle, 1)), ReportMode::Agent);
    assert!(agent.len() <= AGENT_BUDGET);
    for needle in [
        "test_reconcile_ledger",
        "assert compute_delta(batch) == 0",
        "assert -17 == 0",
        "tests/test_ledger.py:44: AssertionError",
    ] {
        assert!(
            agent.contains(needle),
            "Agent digest dropped `{needle}`:\n{agent}"
        );
    }
    Ok(())
}

#[test]
fn group_b_rare_anomalous_lines_at_45_to_55_percent_across_620k_780k_1500k() -> Result {
    let sha_ref = RefHandle::build(
        RefKind::Sha256,
        "0123456789abcdef",
        b"abcd00000000000000000000000000000000000000000000000000000000wxyz",
    )?;
    let anomalies = [
        (
            "structural",
            "CHECKPOINT schema_migration_v7 switched active_engine=wal_v2\n".to_owned(),
            "active_engine=wal_v2",
        ),
        (
            "warning",
            "2026-06-15T12:05:00Z WARNING cache_pool eviction_watermark reached zone=eu\n".to_owned(),
            "eviction_watermark",
        ),
        (
            "status_301",
            "2026-06-15T12:05:00Z INFO worker=3 req_id=aa005000 item_05000 status=301 latency=4ms errors=0 warnings=0 balance=1000 ok\n".to_owned(),
            "status=301",
        ),
        (
            "balance_neg",
            "2026-06-15T12:05:00Z INFO worker=3 req_id=aa005000 item_05000 status=200 latency=4ms errors=0 warnings=0 balance=-58 ok\n".to_owned(),
            "balance=-58",
        ),
        (
            "latency_spike",
            "2026-06-15T12:05:00Z INFO worker=3 req_id=aa005000 item_05000 status=200 latency=4820ms errors=0 warnings=0 balance=1000 ok\n".to_owned(),
            "latency=4820ms",
        ),
        (
            "warnings_nonzero",
            "2026-06-15T12:05:00Z INFO worker=3 req_id=aa005000 item_05000 status=200 latency=4ms errors=0 warnings=3 balance=1000 ok\n".to_owned(),
            "warnings=3",
        ),
        (
            "ref_handle",
            format!(
                "2026-06-15T12:05:00Z INFO worker=3 req_id=aa005000 item_05000 status=200 latency=4ms errors=0 warnings=0 balance=1000 digest={}\n",
                sha_ref.as_str()
            ),
            sha_ref.as_str(),
        ),
    ];

    // Check 620 KiB, 780 KiB, and 1.5 MiB scales at 45%..55% positions.
    let scales = [(6_000usize, 2_700usize), (7_600, 3_800), (14_500, 7_975)];
    for (scale_idx, &(total_rows, inject_at)) in scales.iter().enumerate() {
        for (kind_idx, (label, anomaly_line, needle)) in anomalies.iter().enumerate() {
            // Test all 7 anomalies at 780 KiB, and cycle across 620 KiB & 1.5 MiB for speed.
            if scale_idx != 1 && kind_idx % 2 != scale_idx % 2 {
                continue;
            }
            let mut raw = String::with_capacity((total_rows + 1) * 116);
            for i in 1..=total_rows {
                raw.push_str(&homogeneous_bg_line(i));
                if i == inject_at {
                    raw.push_str(anomaly_line);
                }
            }
            let (captured, map, _) = capture_window(&raw)?;
            assert!(
                captured.contains(needle),
                "Window dropped {label} anomaly at row {inject_at}/{total_rows} (raw={} B)",
                raw.len()
            );
            let mut store = LogStore::new();
            let handle = log_handle("b200000000000001")?;
            let key = handle.as_str().to_owned();
            let tx = RedactedTranscript {
                capture: TranscriptCapture::Combined(captured),
                outcome: ExitOutcome::Success,
                truncated: true,
            };
            let _ = tx.report(map, Some((&mut store, handle, 1)), ReportMode::Agent);
            let hits = store.grep(&key, &escape_regex_literal(needle), 5)?;
            assert_eq!(
                hits.len(),
                1,
                "LogStore::grep missed {label} at row {inject_at}/{total_rows}"
            );
            assert_eq!(hits[0].line_number, inject_at + 1);
        }
    }
    Ok(())
}

#[test]
fn group_b_600_http_404_plus_value_error_and_key_error_at_50_percent() -> Result {
    let mut raw = String::with_capacity(820_000);
    for i in 1..=3_200usize {
        raw.push_str(&homogeneous_bg_line(i));
    }
    for i in 1..=600usize {
        raw.push_str(&format!(
            "WARN worker={} downstream HTTP 404 path=/catalog/item_{i:04}\n",
            i % 8
        ));
    }
    raw.push_str("ValueError: inconsistent checksum epoch 9\n");
    raw.push_str(concat!(
        "Traceback (most recent call last):\n",
        "  File \"src/shards.py\", line 88, in resolve\n",
        "    return table[key]\n",
        "KeyError: 'shard_map_missing'\n",
    ));
    for i in 3_201..=7_000usize {
        raw.push_str(&homogeneous_bg_line(i));
    }
    assert!(raw.len() >= 760 * 1024);

    let (captured, map, _) = capture_window(&raw)?;
    assert!(captured.contains("path=/catalog/item_0001"));
    assert!(
        !captured.contains("path=/catalog/item_0599"),
        "HTTP 404 was not capped at 64"
    );
    assert!(captured.contains("ValueError: inconsistent checksum epoch 9"));
    assert!(captured.contains("KeyError: 'shard_map_missing'"));

    let mut store = LogStore::new();
    let handle = log_handle("b300000000000001")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(captured),
        outcome: ExitOutcome::ExitCode(1),
        truncated: true,
    };
    let agent = tx.report(map, Some((&mut store, handle, 1)), ReportMode::Agent);
    assert!(agent.len() <= AGENT_BUDGET);
    assert!(
        agent.contains("ValueError: inconsistent checksum epoch 9"),
        "{agent}"
    );
    assert!(agent.contains("KeyError: 'shard_map_missing'"), "{agent}");
    assert!(agent.contains("omitted by family: HTTP_404 +"), "{agent}");
    Ok(())
}

#[test]
fn group_b_deep_30_frame_traceback_and_rust_go_preceding_in_middle() -> Result {
    let mut raw = String::with_capacity(800_000);
    for i in 1..=3_600usize {
        raw.push_str(&homogeneous_bg_line(i));
    }
    raw.push_str("Traceback (most recent call last):\n");
    for f in 1..=30usize {
        raw.push_str(&format!(
            "  File \"src/stage_{f:02}.py\", line {}, in exec_stage_{f:02}\n    return next_stage_{f:02}(ctx)\n",
            f * 7
        ));
    }
    raw.push_str("ValueError: deep_30_frame_middle_cause\n");
    for i in 3_601..=3_620usize {
        raw.push_str(&homogeneous_bg_line(i));
    }
    raw.push_str(concat!(
        "---- billing::tests::rounding stdout ----\n",
        "trace_step=4 delta=-12\n",
        "thread 'billing::tests::rounding' panicked at crates/billing/src/lib.rs:41:5:\n",
        "assertion `left == right` failed\n",
        "  left: -12\n",
        " right: 0\n",
    ));
    for i in 3_621..=3_640usize {
        raw.push_str(&homogeneous_bg_line(i));
    }
    raw.push_str(concat!(
        "=== RUN   TestSettlement\n",
        "    settle_test.go:77: ledger drift -9\n",
        "--- FAIL: TestSettlement (0.02s)\n",
    ));
    for i in 3_641..=7_200usize {
        raw.push_str(&homogeneous_bg_line(i));
    }

    let (captured, _, _) = capture_window(&raw)?;
    for expected in [
        "src/stage_01.py",
        "src/stage_30.py",
        "return next_stage_30(ctx)",
        "ValueError: deep_30_frame_middle_cause",
        "---- billing::tests::rounding stdout ----",
        "trace_step=4 delta=-12",
        "left: -12",
        "right: 0",
        "=== RUN   TestSettlement",
        "settle_test.go:77: ledger drift -9",
        "--- FAIL: TestSettlement (0.02s)",
    ] {
        assert!(captured.contains(expected), "Window lost `{expected}`");
    }
    Ok(())
}

#[test]
fn group_b_70k_building_regression_empty_60001_and_exact_70001_to_70004_island() -> Result {
    let mut win = Window::default();
    for _ in 0..70_000usize {
        win.push("building\n");
    }
    let secret_ref = RefHandle::build(RefKind::Secret, "0123456789abcdef", b"sec")?;
    win.push(&format!("error: MIDDLE {}\n", secret_ref.as_str()));
    win.push("  --> src/start.rs:5\n");
    for _ in 0..70_000usize {
        win.push("building\n");
    }
    win.push("panic: FINAL_CAUSE\n");
    let (kept, jumps) = win.finish();
    assert!(kept.len() <= CAPTURE_BYTES);
    let map =
        LineMap::new(jumps, kept.lines().count()).map_err(|e| format!("invalid LineMap: {e}"))?;

    let mut store = LogStore::new();
    let handle = log_handle("b500000000000001")?;
    let key = handle.as_str().to_owned();
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(kept),
        outcome: ExitOutcome::ExitCode(7),
        truncated: true,
    };
    let _ = tx.report(map, Some((&mut store, handle, 1)), ReportMode::Plain);

    let gap = store.slice_raw_at(&key, 60_001, 60_003, 2)?;
    assert!(
        gap.text.is_empty(),
        "expected empty gap 60001..60003, got: {}",
        gap.text
    );
    assert!(gap.truncation_notice.is_some());

    let island = store.slice_raw_at(&key, 70_001, 70_002, 2)?;
    assert!(island.text.contains("error: MIDDLE ") && island.text.contains("  --> src/start.rs:5"));

    let all = store.slice_raw_at(&key, 1, 140_003, 2)?;
    let notice = all.truncation_notice.as_deref().unwrap_or("");
    assert!(
        notice.contains("70001..=70004"),
        "expected exact 70001..=70004 island, got: {notice}"
    );
    Ok(())
}

#[test]
fn group_b_5000_unique_non_error_lines_obey_budget_and_keep_late_errors() -> Result {
    let mut raw = String::with_capacity(950_000);
    for i in 1..=2_200usize {
        raw.push_str(&homogeneous_bg_line(i));
    }
    // 5,000 structurally distinct non-error lines using base-26 alphabetic tokens.
    for i in 0..5_000usize {
        let a = char::from(b'a' + u8::try_from((i / 676) % 26).unwrap_or(0));
        let b = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap_or(0));
        let c = char::from(b'a' + u8::try_from(i % 26).unwrap_or(0));
        raw.push_str(&format!(
            "metric_{a}{b}{c} stage_{c}{b}{a} alpha_{b}{a}{c} payload_ok\n"
        ));
    }
    raw.push_str("error[E0502]: cannot borrow ledger as mutable\n  --> src/ledger.rs:19:5\n");
    raw.push_str("RuntimeError: late_middle_after_5k_unique\n");
    raw.push_str("WARN upstream HTTP 503 late_middle_gateway\n");
    for i in 2_201..=4_500usize {
        raw.push_str(&homogeneous_bg_line(i));
    }
    raw.push_str("FATAL tail_final_after_unique_storm\n");

    let (captured, _, jumps) = capture_window(&raw)?;
    assert!(captured.len() <= CAPTURE_BYTES);
    assert!(jumps.len() <= 513);
    for expected in [
        "error[E0502]: cannot borrow ledger as mutable",
        "src/ledger.rs:19:5",
        "RuntimeError: late_middle_after_5k_unique",
        "WARN upstream HTTP 503 late_middle_gateway",
        "FATAL tail_final_after_unique_storm",
    ] {
        assert!(
            captured.contains(expected),
            "5k unique lines starved `{expected}`"
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(32)))]

    #[test]
    fn prop_group_a_stored_ref_invariants_budget_omitted_coords_and_zero_pii(
        storm_count in 8usize..96,
        rare_mask in 1u8..16,
        gap in prop::option::of(10usize..200),
    ) {
        let mut raw = String::with_capacity(storm_count * 120 + 2_048);
        for i in 1..=storm_count {
            raw.push_str(&format!(
                "WARN worker={i:03} tenant=acme_secret_bank email=ops@private.example HTTP 503 slot={i:03}\n"
            ));
        }
        let mut expected_rare: Vec<&str> = Vec::new();
        let mut rare_blocks = 0usize;
        if rare_mask & 1 != 0 {
            raw.push_str("error[E0308]: prop_type_mismatch\n  --> src/p.rs:3:1\n");
            expected_rare.push("prop_type_mismatch");
            rare_blocks += 1;
        }
        if rare_mask & 2 != 0 {
            raw.push_str("ERROR connect ECONNREFUSED tenant=acme_secret_bank\n");
            expected_rare.push("ECONNREFUSED");
            rare_blocks += 1;
        }
        if rare_mask & 4 != 0 {
            raw.push_str("ValueError: prop_value_root_cause\n");
            expected_rare.push("prop_value_root_cause");
            rare_blocks += 1;
        }
        if rare_mask & 8 != 0 {
            raw.push_str("FATAL prop_fatal_divergence\n");
            expected_rare.push("prop_fatal_divergence");
            rare_blocks += 1;
        }
        // Ensure scrubbed raw still exceeds 16 KiB so Agent runs `agent_digest`.
        let mut pad_idx = 0usize;
        while raw.len() <= AGENT_BUDGET + 4_096 {
            pad_idx += 1;
            raw.push_str(&format!(
                "artifact step_{pad_idx:04} filler_row_0123456789abcdef_padding_ok\n"
            ));
        }
        let total_rows = raw.lines().count();
        let jumps = match gap {
            Some(skip) => vec![(2, skip)],
            None => Vec::new(),
        };
        let map = LineMap::new(jumps, total_rows).expect("valid LineMap");
        let max_src = total_rows + gap.unwrap_or(0);
        let mut store = LogStore::new();
        let handle = RefHandle::build(RefKind::Log, "c100000000000001", b"log").expect("handle");
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(raw),
            outcome: ExitOutcome::ExitCode(1),
            truncated: false,
        };
        let out = tx.report(map, Some((&mut store, handle, 1)), ReportMode::Agent);

        prop_assert!(out.len() <= AGENT_BUDGET, "len={} > {AGENT_BUDGET}", out.len());
        prop_assert!(!out.contains("acme_secret_bank"), "leaked tenant:\n{out}");
        prop_assert!(!out.contains("ops@private.example"), "leaked email:\n{out}");
        for needle in expected_rare {
            prop_assert!(out.contains(needle), "lost rare `{needle}`:\n{out}");
        }

        let admitted_blocks = out.matches(" [occurrences=").count();
        let expected_total = storm_count + rare_blocks;
        let omitted_line = out
            .lines()
            .find(|l| l.starts_with("... (+") && l.contains("omitted error block"));
        let omitted_count: usize = omitted_line
            .and_then(|l| l.strip_prefix("... (+")?.split_once(' ')?.0.parse().ok())
            .unwrap_or(0);
        prop_assert_eq!(admitted_blocks + omitted_count, expected_total);

        if let Some(line) = omitted_line {
            let coords = line.split_once(", L").map_or("", |(_, c)| c).trim_end_matches(')');
            let (a_s, b_s) = coords.split_once("..").unwrap_or((coords, coords));
            let a = a_s.parse::<usize>().unwrap_or(0);
            let b = b_s.parse::<usize>().unwrap_or(0);
            prop_assert!(a >= 1 && a <= b && b <= max_src, "bad coords {a}..{b} max={max_src}");
        }
        if let Some(fam_line) = out.lines().find(|l| l.starts_with("... omitted by family: ")) {
            prop_assert!(fam_line.len() < 256);
            prop_assert!(!fam_line.contains("acme_secret_bank"));
            prop_assert!(!fam_line.contains("ops@private.example"));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn prop_group_b_window_universal_invariants(
        head_rows in 2_100usize..2_300,
        flood_errors in 70usize..120,
        unique_noise in 20usize..180,
        chunk_size in prop::sample::select(vec![137usize, 513, 4096]),
    ) {
        let mut raw = String::with_capacity(620_000);
        for i in 1..=head_rows {
            raw.push_str(&homogeneous_bg_line(i));
        }
        for i in 1..=flood_errors {
            raw.push_str(&format!("WARN flood_{i:04} HTTP 404 item={i:04}\n"));
        }
        for i in 0..unique_noise {
            let a = char::from(b'a' + u8::try_from((i / 26) % 26).unwrap_or(0));
            let b = char::from(b'a' + u8::try_from(i % 26).unwrap_or(0));
            raw.push_str(&format!("rare_tok_{a}{b} probe_{b}{a} ok\n"));
        }
        raw.push_str("ValueError: prop_unseen_middle_cause\n");
        for i in (head_rows + 1)..=(head_rows * 2) {
            raw.push_str(&homogeneous_bg_line(i));
        }

        let mut whole = Window::default();
        whole.push(&raw);
        let (text, jumps) = whole.finish();
        prop_assert!(text.len() <= CAPTURE_BYTES);
        prop_assert!(jumps.len() <= 513);
        prop_assert!(LineMap::new(jumps.clone(), text.lines().count()).is_ok());
        prop_assert!(text.contains("ValueError: prop_unseen_middle_cause"));

        let mut chunked = Window::default();
        for slice in raw.as_bytes().chunks(chunk_size) {
            if let Ok(part) = std::str::from_utf8(slice) {
                chunked.push(part);
            }
        }
        prop_assert_eq!(chunked.finish(), (text, jumps));
    }
}
