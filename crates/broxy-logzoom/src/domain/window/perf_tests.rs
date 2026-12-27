//! Window middle-quota, unseen-family survival, novel structural retention, and chunk-invariance
//! tests.

use super::{CAPTURE_BYTES, LineMap, MAX_PER_FAMILY_SEEN, MAX_SEEN_ERRORS, Window};

const PAD_LINE: &str = "INFO 2026-01-01T00:00:00Z worker=1 latency=4ms status=200 ok pad00000\n";

fn push_pad(buf: &mut String, rows: usize) {
    for _ in 0..rows {
        buf.push_str(PAD_LINE);
    }
}

fn capture_checked(input: &str) -> (String, Vec<(usize, usize)>) {
    let mut win = Window::default();
    win.push(input);
    let (text, jumps) = win.finish();
    assert!(
        text.len() <= CAPTURE_BYTES,
        "Window exceeded CAPTURE_BYTES: {}",
        text.len()
    );
    assert!(jumps.len() <= 513, "jumps exceeded 513: {}", jumps.len());
    assert!(LineMap::new(jumps.clone(), text.lines().count()).is_ok());
    (text, jumps)
}

#[test]
fn middle_600_same_family_errors_cap_at_quota_and_preserve_unseen_and_tail_errors() {
    let head_pad_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 60;
    let tail_flush_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 40;
    let mut buf =
        String::with_capacity((head_pad_rows + tail_flush_rows) * PAD_LINE.len() + 64_000);

    push_pad(&mut buf, head_pad_rows);
    for idx in 0..600usize {
        buf.push_str(&format!("ERROR middle_unique_{idx:04} failed\n"));
        buf.push_str(PAD_LINE);
    }
    // Distinct unseen families arriving AFTER 600 generic errors MUST survive!
    buf.push_str("middle_late status=500 unseen_family_survives\n");
    buf.push_str("middle_late http_status=502 unseen_family_survives\n");

    push_pad(&mut buf, tail_flush_rows);
    buf.push_str("ERROR tail_late_unique_9999 critical failure\n");
    buf.push_str("tail_late upstream gateway status=500 internal\n");
    buf.push_str("tail_late proxy response http_status=502 bad gateway\n");
    buf.push_str("tail_late worker healthcheck status: failed\n");
    buf.push_str("tail_late command exit status 1\n");
    push_pad(&mut buf, 16);

    let (text, _) = capture_checked(&buf);
    assert!(text.contains("ERROR middle_unique_0000 failed"));
    assert!(text.contains(&format!(
        "ERROR middle_unique_{:04} failed",
        MAX_PER_FAMILY_SEEN - 1
    )));
    assert!(!text.contains(&format!(
        "ERROR middle_unique_{MAX_PER_FAMILY_SEEN:04} failed"
    )));
    assert!(!text.contains("ERROR middle_unique_0599 failed"));
    assert!(text.contains("middle_late status=500 unseen_family_survives"));
    assert!(text.contains("middle_late http_status=502 unseen_family_survives"));
    assert!(text.contains("ERROR tail_late_unique_9999 critical failure"));
    assert!(text.contains("tail_late upstream gateway status=500 internal"));
    assert!(text.contains("tail_late proxy response http_status=502 bad gateway"));
    assert!(text.contains("tail_late worker healthcheck status: failed"));
    assert!(text.contains("tail_late command exit status 1"));
}

#[test]
fn late_http_status_errors_and_standalone_middle_novel_line_survive() {
    let head_pad_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 60;
    let tail_flush_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 40;
    let mut buf = String::with_capacity((head_pad_rows + tail_flush_rows + 400) * PAD_LINE.len());

    push_pad(&mut buf, head_pad_rows);
    buf.push_str("INFO req=8001 status=500 upstream\n");
    push_pad(&mut buf, 20);
    buf.push_str("INFO req=8002 http_status=502 proxy\n");
    push_pad(&mut buf, 20);
    buf.push_str("INFO req=8003 status: failed\n");
    buf.push_str("followup_after_failed exit status 1\n");
    push_pad(&mut buf, 20);
    // Structurally rare non-error middle line is retained under the novelty contract.
    buf.push_str("standalone_middle exit status 1\n");

    push_pad(&mut buf, tail_flush_rows);
    buf.push_str("tail_standalone exit status 1\n");
    push_pad(&mut buf, 10);

    let (text, _) = capture_checked(&buf);
    assert!(text.contains("INFO req=8001 status=500 upstream"));
    assert!(text.contains("INFO req=8002 http_status=502 proxy"));
    assert!(text.contains("INFO req=8003 status: failed"));
    assert!(text.contains("followup_after_failed exit status 1"));
    assert!(text.contains("standalone_middle exit status 1"));
    assert!(text.contains("tail_standalone exit status 1"));
}

#[test]
fn unseen_rustc_and_http_survive_flood_and_global_512_cap_never_leaks_followup() {
    let head_pad_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 60;
    let tail_flush_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 40;
    let mut buf =
        String::with_capacity((head_pad_rows + tail_flush_rows) * PAD_LINE.len() + 64_000);

    push_pad(&mut buf, head_pad_rows);
    // Exhaust normal slots (448 = 7x64) then fill all 64 unseen-family reserve slots (448..512).
    for fam in 0..7usize {
        for idx in 0..MAX_PER_FAMILY_SEEN {
            let code = 400 + fam;
            buf.push_str(&format!("WARN flood_{fam}_{idx:03} HTTP {code}\n"));
        }
    }
    for extra in 0..64usize {
        let code = 410 + extra;
        buf.push_str(&format!("WARN reserve_unseen_{extra:02} HTTP {code}\n"));
    }
    // 513th error arrives immediately while follow_up > 0 and must not leak into follow-up.
    buf.push_str("ERROR global_cap_513th_must_drop\n");
    buf.push_str(PAD_LINE);

    push_pad(&mut buf, tail_flush_rows);
    buf.push_str("ERROR final_tail_error_after_global_cap\n");

    let (text, _) = capture_checked(&buf);
    assert!(text.contains("WARN flood_0_000 HTTP 400"));
    assert!(text.contains("WARN reserve_unseen_63 HTTP 473"));
    assert!(!text.contains("ERROR global_cap_513th_must_drop"));
    assert!(text.contains("ERROR final_tail_error_after_global_cap"));

    // Separate flood of 511 generic errors leaves full reserve for rustc + HTTP 502.
    let mut mixed =
        String::with_capacity((head_pad_rows + tail_flush_rows) * PAD_LINE.len() + 48_000);
    push_pad(&mut mixed, head_pad_rows);
    for idx in 0..(MAX_SEEN_ERRORS - 1) {
        mixed.push_str(&format!("ERROR cap_block_{idx:04} failed\n"));
        push_pad(&mut mixed, 5);
    }
    mixed.push_str("error[E0308]: mismatched types\n");
    mixed.push_str(" --> src/lib.rs:42:9\n");
    mixed.push_str("  | expected u64, found &str\n");
    mixed.push_str("immediate_unseen http_status=502 survives\n");
    push_pad(&mut mixed, tail_flush_rows);
    mixed.push_str("ERROR final_tail_error_after_block_cap\n");

    let (mixed_text, _) = capture_checked(&mixed);
    assert!(mixed_text.contains("error[E0308]: mismatched types"));
    assert!(mixed_text.contains(" --> src/lib.rs:42:9"));
    assert!(mixed_text.contains("  | expected u64, found &str"));
    assert!(mixed_text.contains("immediate_unseen http_status=502 survives"));
    assert!(mixed_text.contains("ERROR final_tail_error_after_block_cap"));
}

#[test]
fn chunked_streaming_across_quota_and_tail_matches_whole_push() {
    let head_pad_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 40;
    let tail_flush_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 30;
    let mut buf =
        String::with_capacity((head_pad_rows + tail_flush_rows) * PAD_LINE.len() + 40_000);

    push_pad(&mut buf, head_pad_rows);
    for idx in 0..550usize {
        buf.push_str(&format!("ERROR stream_err_{idx:04} status=500\n"));
    }
    buf.push_str("INFO anomaly balance=-58\n");
    push_pad(&mut buf, tail_flush_rows);
    buf.push_str("ERROR stream_tail_late http_status=502\n");

    let whole = capture_checked(&buf);
    let mut chunked = Window::default();
    for chunk in buf.as_bytes().chunks(137) {
        if let Ok(piece) = std::str::from_utf8(chunk) {
            chunked.push(piece);
        }
    }
    assert_eq!(chunked.finish(), whole);
    assert!(whole.0.contains("ERROR stream_err_0000 status=500"));
    assert!(whole.0.contains("INFO anomaly balance=-58"));
    assert!(whole.0.contains("ERROR stream_tail_late http_status=502"));
}
