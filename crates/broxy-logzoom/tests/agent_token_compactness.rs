//! Integration tests for PR-10WH-14: strict `+1`/constant labeled telemetry sequence folding
//! and lossless decorative ASCII banner/progress compaction in `ReportMode::Agent`.

use broxy_logzoom::{
    ExitOutcome, LogStore, RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::LineMap,
};
use broxy_vault::{RefHandle, RefKind};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const HANDLE_ID: &str = "0123456789abcdef";

fn run_agent_online(raw: String, outcome: ExitOutcome) -> Result<String> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, HANDLE_ID, b"log")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw),
        outcome,
        truncated: false,
    };
    Ok(tx.report(
        LineMap::default(),
        Some((&mut store, handle, 1)),
        ReportMode::Agent,
    ))
}

fn build_pytest_batch(noise_lines: usize) -> String {
    let mut out = String::with_capacity(noise_lines * 48 + 900);
    out.push_str(concat!(
        "============================= test session starts ==============================\n",
        "collected 1 item\n\n",
        "F                                                                       [100%]\n\n",
        "=================================== FAILURES ===================================\n",
        "__________________________________ test_batch __________________________________\n\n",
        "    def test_batch():\n",
        ">       assert 7432 == 5120\n",
        "E       assert 7432 == 5120\n\n",
        "tests/test_batch.py:12: AssertionError\n",
        "---------------------------- Captured stdout call ------------------------------\n",
    ));
    let mid = noise_lines / 2;
    for i in 0..mid {
        out.push_str(&format!("INFO batch trace record {i} work in progress\n"));
    }
    out.push_str("proof ticket-lime offset=4321\n");
    for i in mid..noise_lines {
        out.push_str(&format!("INFO batch trace record {i} work in progress\n"));
    }
    out.push_str(concat!(
        "=========================== short test summary info ============================\n",
        "FAILED tests/test_batch.py::test_batch - assert 7432 == 5120\n",
        "============================== 1 failed in 0.12s ===============================\n",
    ));
    out
}

#[test]
fn pytest_noise_40_500_2400_folds_seq_preserves_proof_first_run() -> Result {
    for noise in [40usize, 500, 2_400] {
        let raw = build_pytest_batch(noise);
        let out = run_agent_online(raw.clone(), ExitOutcome::ExitCode(1))?;
        assert!(
            out.contains("assert 7432 == 5120"),
            "noise={noise} lost assert:\n{out}"
        );
        assert!(
            out.contains("proof ticket-lime offset=4321"),
            "noise={noise} lost middle proof:\n{out}"
        );
        assert!(
            out.contains(&format!("folded={noise} summarized (full log stored)\n")),
            "noise={noise} missing honest folded header:\n{out}"
        );
        let half = noise / 2;
        assert!(
            out.contains(&format!("INFO batch trace record 0..{} work in progress\n", half - 1)),
            "noise={noise} missing first folded range:\n{out}"
        );
        assert!(
            out.contains(&format!(
                "INFO batch trace record {half}..{} work in progress\n",
                noise - 1
            )),
            "noise={noise} missing second folded range:\n{out}"
        );
        assert!(
            out.len() < 700,
            "noise={noise} output too large ({} B >= 700 B):\n{out}",
            out.len()
        );
        if noise == 2_400 {
            assert!(
                raw.len() > out.len().saturating_mul(150),
                "expected >150x compression on 2400 rows, got raw={} out={}",
                raw.len(),
                out.len()
            );
        }
    }
    Ok(())
}

#[test]
fn labeled_seq_breaks_on_gap_or_non_step_one_or_forbidden_key() -> Result {
    // 1. Gap breaks the run; anomalous `record 99` and trailing `record 100` stay verbatim.
    let gap_log = concat!(
        "INFO batch trace pipeline record 0 work in progress status=200 ok\n",
        "INFO batch trace pipeline record 1 work in progress status=200 ok\n",
        "INFO batch trace pipeline record 2 work in progress status=200 ok\n",
        "INFO batch trace pipeline record 99 work in progress status=200 ok\n",
        "INFO batch trace pipeline record 100 work in progress status=200 ok\n",
    );
    let out_gap = run_agent_online(gap_log.to_owned(), ExitOutcome::Success)?;
    assert!(
        out_gap.contains("INFO batch trace pipeline record 0..2 work in progress status=200 ok\n"),
        "expected 0..2 fold:\n{out_gap}"
    );
    assert!(
        out_gap.contains("INFO batch trace pipeline record 99 work in progress status=200 ok\n"),
        "gap value 99 was absorbed:\n{out_gap}"
    );
    assert!(
        out_gap.contains("INFO batch trace pipeline record 100 work in progress status=200 ok\n"),
        "post-gap 100 was absorbed:\n{out_gap}"
    );

    // 2. Non-step-one (`0, 2, 4, 6`) never folds.
    let step_two = concat!(
        "INFO batch trace record 0 work in progress\n",
        "INFO batch trace record 2 work in progress\n",
        "INFO batch trace record 4 work in progress\n",
        "INFO batch trace record 6 work in progress\n",
    );
    let out_step2 = run_agent_online(step_two.to_owned(), ExitOutcome::Success)?;
    assert_eq!(out_step2, step_two, "step=+2 must not fold:\n{out_step2}");

    // 3. Key outside closed whitelist (`balance=1007..1010`) never folds even with +1 step.
    let forbidden_key = concat!(
        "INFO account balance=1007 ok\n",
        "INFO account balance=1008 ok\n",
        "INFO account balance=1009 ok\n",
        "INFO account balance=1010 ok\n",
    );
    let out_bal = run_agent_online(forbidden_key.to_owned(), ExitOutcome::Success)?;
    assert_eq!(out_bal, forbidden_key, "balance= must not fold:\n{out_bal}");

    // 4. Guards: non-zero `errors=1`, source location `src/main.rs:12`, and vault handle `{{ref:sec_...}}`.
    let err_counter = concat!(
        "INFO item 0 errors=1 ok\n",
        "INFO item 1 errors=1 ok\n",
        "INFO item 2 errors=1 ok\n",
    );
    assert_eq!(
        run_agent_online(err_counter.to_owned(), ExitOutcome::Success)?,
        err_counter,
        "errors=1 must never fold"
    );

    let src_loc = concat!(
        "INFO item 0 src/main.rs:12 ok\n",
        "INFO item 1 src/main.rs:12 ok\n",
        "INFO item 2 src/main.rs:12 ok\n",
    );
    assert_eq!(
        run_agent_online(src_loc.to_owned(), ExitOutcome::Success)?,
        src_loc,
        "source location must never fold"
    );

    let vault_ref = RefHandle::build(RefKind::Secret, "1122334455667788", b"secret")?;
    let vault_log = format!(
        "INFO item 0 {} ok\nINFO item 1 {} ok\nINFO item 2 {} ok\n",
        vault_ref.as_str(),
        vault_ref.as_str(),
        vault_ref.as_str(),
    );
    let out_vault = run_agent_online(vault_log, ExitOutcome::Success)?;
    assert!(
        !out_vault.contains("folded=") && out_vault.matches(vault_ref.as_str()).count() == 3,
        "vault ref rows must never fold:\n{out_vault}"
    );

    // 5. Form B (`key=N`) folds strictly +1, rejects ambiguous multi-counter rows and mismatched key case.
    let kv_min = concat!(
        "INFO chunk=0 dispatch pipeline stage complete status=200 ok\n",
        "INFO chunk=1 dispatch pipeline stage complete status=200 ok\n",
        "INFO chunk=2 dispatch pipeline stage complete status=200 ok\n",
    );
    let out_kv_min = run_agent_online(kv_min.to_owned(), ExitOutcome::Success)?;
    assert!(
        out_kv_min.contains("L1..3 [x3 ~] INFO chunk=0..2 dispatch pipeline stage complete status=200 ok\n"),
        "expected 3-line chunk=0..2 fold:\n{out_kv_min}"
    );

    let kv_log = concat!(
        "INFO chunk=0 ok\n",
        "INFO chunk=1 ok\n",
        "INFO chunk=2 ok\n",
        "INFO chunk=3 ok\n",
        "INFO chunk=4 ok\n",
        "INFO chunk=5 ok\n",
        "INFO chunk=6 ok\n",
        "INFO chunk=7 ok\n",
    );
    let out_kv = run_agent_online(kv_log.to_owned(), ExitOutcome::Success)?;
    assert!(
        out_kv.contains("L1..8 [x8 ~] INFO chunk=0..7 ok\n"),
        "expected chunk=0..7 fold:\n{out_kv}"
    );

    let multi_seq = concat!(
        "INFO record 0 item 0 ok\n",
        "INFO record 1 item 1 ok\n",
        "INFO record 2 item 2 ok\n",
        "INFO record 3 item 3 ok\n",
    );
    assert_eq!(
        run_agent_online(multi_seq.to_owned(), ExitOutcome::Success)?,
        multi_seq,
        "ambiguous multi-counter rows must not fold"
    );

    let case_mismatch = concat!(
        "INFO chunk=0 ok\n",
        "INFO CHUNK=1 ok\n",
        "INFO chunk=2 ok\n",
        "INFO CHUNK=3 ok\n",
    );
    assert_eq!(
        run_agent_online(case_mismatch.to_owned(), ExitOutcome::Success)?,
        case_mismatch,
        "case-mismatched Form B keys must not fold"
    );

    // 6. Constant labeled counter with timestamps preserves zero-padded scalar (no `04..04`).
    let const_kv = concat!(
        "2026-12-26T07:00:01Z INFO step=04 worker=1 status=200 ok\n",
        "2026-12-26T07:00:02Z INFO step=04 worker=2 status=200 ok\n",
        "2026-12-26T07:00:03Z INFO step=04 worker=3 status=200 ok\n",
        "2026-12-26T07:00:04Z INFO step=04 worker=4 status=200 ok\n",
    );
    let out_const = run_agent_online(const_kv.to_owned(), ExitOutcome::Success)?;
    assert!(
        out_const.contains("INFO step=04 worker=1..4 status=200 ok\n"),
        "expected constant step=04 without range:\n{out_const}"
    );
    Ok(())
}

#[test]
fn decorative_banners_and_progress_padding_compact_losslessly_without_touching_diffs_or_cargo()
-> Result {
    let banners = concat!(
        "=================================== FAILURES ===================================\n",
        "__________________________________ test_batch __________________________________\n",
        "---------------------------- Captured stdout call ------------------------------\n",
        "F                                                                       [100%]\n",
        "tests/a.py::test_x                                                      [ 50%]\n",
        "====================\n",
        "____________________\n",
        "--------------------\n",
        "****** SECTION ******\n",
    );
    let out_banners = run_agent_online(banners.to_owned(), ExitOutcome::Success)?;
    let expected = concat!(
        "=== FAILURES ===\n",
        "___ test_batch ___\n",
        "--- Captured stdout call ---\n",
        "F [100%]\n",
        "tests/a.py::test_x [ 50%]\n",
        "===\n",
        "___\n",
        "---\n",
        "*** SECTION ***\n",
    );
    assert_eq!(out_banners, expected);

    // Short cargo/pytest borders (<6), short rulers (<12), star rulers, indented lines, quotes, refs stay verbatim.
    let log_ref = RefHandle::build(RefKind::Log, HANDLE_ID, b"log")?;
    let preserved = format!(
        concat!(
            "---- ledger::tests::balance_drift stdout ----\n",
            "==== 5 passed, 0 failed in 0.42s ====\n",
            "-----------\n",
            "****************\n",
            "    =================================== FAILURES ===================================\n",
            "\tF                                                                       [100%]\n",
            "====== \"quoted title\" ======\n",
            "====== {} ======\n",
            "{{x}}                                                                     [100%]\n",
        ),
        log_ref.as_str(),
    );
    assert_eq!(run_agent_online(preserved.clone(), ExitOutcome::Success)?, preserved);

    // Unified diff lines must remain 100% verbatim even when resembling decorative banners.
    let diff = concat!(
        "diff --git a/doc.txt b/doc.txt\n",
        "--- a/doc.txt\n",
        "+++ b/doc.txt\n",
        "@@ -1,3 +1,3 @@\n",
        "-old\n",
        "+=================================== FAILURES ===================================\n",
        " __________________________________ test_batch __________________________________\n",
        " F                                                                       [100%]\n",
    );
    assert_eq!(run_agent_online(diff.to_owned(), ExitOutcome::Success)?, diff);

    // Standalone JSON lines must remain 100% verbatim (both success passthrough and non-zero failure).
    let json_line = "{\"line\":\"========================================\"}\n";
    assert_eq!(
        run_agent_online(json_line.to_owned(), ExitOutcome::Success)?,
        json_line
    );
    let json_failed = run_agent_online(
        format!("{json_line}ERROR check failed\n"),
        ExitOutcome::ExitCode(1),
    )?;
    assert!(json_failed.contains(json_line), "JSON line altered:\n{json_failed}");
    Ok(())
}

#[test]
fn noise_0_pytest_shrinks_without_adding_header_and_preserves_line_numbers() -> Result {
    let raw = build_pytest_batch(0);
    let out = run_agent_online(raw.clone(), ExitOutcome::ExitCode(1))?;
    assert!(
        !out.contains("folded=") && !out.contains("(full log stored)"),
        "noise=0 must not add online_header:\n{out}"
    );
    assert!(
        out.len() + 250 < raw.len(),
        "expected noticeable shrinkage on noise=0 pytest: raw={} out={}\n{out}",
        raw.len(),
        out.len()
    );
    for fact in [
        "assert 7432 == 5120",
        "proof ticket-lime offset=4321",
        "FAILED tests/test_batch.py::test_batch - assert 7432 == 5120",
        "=== FAILURES ===",
        "___ test_batch ___",
        "--- Captured stdout call ---",
        "F [100%]",
    ] {
        assert!(out.contains(fact), "missing fact `{fact}`:\n{out}");
    }
    let body = out
        .strip_prefix("FAILED (exit code 1)\n")
        .ok_or("expected FAILED status line")?;
    assert_eq!(
        body.lines().count(),
        raw.lines().count(),
        "line count must stay 1:1 on noise=0:\n{out}"
    );

    // Passing noise=0 pytest shrinks cleanly with exact line count and zero extra header lines.
    let passing = concat!(
        "============================= test session starts ==============================\n",
        "collected 1 item\n\n",
        ".                                                                       [100%]\n\n",
        "============================== 1 passed in 0.05s ===============================\n",
    );
    let out_pass = run_agent_online(passing.to_owned(), ExitOutcome::Success)?;
    assert!(out_pass.len() + 150 < passing.len(), "{out_pass}");
    assert_eq!(out_pass.lines().count(), passing.lines().count(), "{out_pass}");
    Ok(())
}
