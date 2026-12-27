//! Byte-for-byte equivalence tests comparing `Window` against verbatim `main@40d33fc`
//! `select_middle` across late-error, follow-up, cap-boundary, and tail scenarios.

use std::collections::{HashSet, VecDeque};

use super::super::diagnostics::{BlockKind, advance_block, is_assert_continuation, is_error_line};
use super::super::digest::normalize_error_identity;
use super::{
    CAPTURE_BYTES, LINE_CLIPPED_MARKER, LineMap, MAX_BLOCK_CONTEXT, MAX_FOLLOW_UP,
    MAX_SEEN_ERRORS, Window,
};

const PAD_LINE: &str =
    "INFO 2026-01-01T00:00:00Z worker=1 latency=4ms status=200 ok pad00000\n";

/// Verbatim replica of `Window` from `main@40d33fc` (prior to PR-10WH-11) used as a byte-for-byte
/// oracle for both retained output and `jumps`.
#[derive(Default)]
struct BaselineWindow {
    head: String,
    tail: VecDeque<(usize, String)>,
    tail_bytes: usize,
    pending: String,
    rows: usize,
    retained: usize,
    last_kept: usize,
    jumps: Vec<(usize, usize)>,
    seen: HashSet<String>,
    block: BlockKind,
    context: usize,
    follow_up: usize,
}

impl BaselineWindow {
    fn push(&mut self, chunk: &str) {
        for part in chunk.split_inclusive('\n') {
            let limit = 16 * 1024;
            if self.pending.len() <= limit {
                let end = part.floor_char_boundary((limit - self.pending.len()).min(part.len()));
                self.pending.push_str(part.get(..end).unwrap_or(""));
                if end < part.len() {
                    self.pending.push_str(LINE_CLIPPED_MARKER);
                }
            }
            if part.ends_with('\n') {
                if !self.pending.ends_with('\n') {
                    self.pending.push('\n');
                }
                self.row();
            }
        }
    }

    fn row(&mut self) {
        self.rows += 1;
        let line = std::mem::take(&mut self.pending);
        self.tail_bytes += line.len();
        self.tail.push_back((self.rows, line));
        while self.tail_bytes > CAPTURE_BYTES * 3 / 8 {
            let Some((number, text)) = self.tail.pop_front() else {
                break;
            };
            self.tail_bytes -= text.len();
            if self.head.len() + text.len() <= CAPTURE_BYTES * 3 / 8 && self.retained + 1 == number
            {
                self.keep_head(number, &text);
            } else if self.head.len() + text.len() <= CAPTURE_BYTES * 5 / 8 {
                self.select_middle_baseline(number, &text);
            } else {
                self.reset_block();
            }
        }
    }

    fn keep_head(&mut self, number: usize, text: &str) {
        self.keep(number, text);
        if self.context > 0
            && let Some(next_block) = advance_block(self.block, text)
        {
            self.block = next_block;
            self.context -= 1;
            self.follow_up = self.follow_up.saturating_sub(1);
            return;
        }
        if is_error_line(text) {
            self.start_block(number, text);
            return;
        }
        self.step_follow_up();
    }

    /// Exact `select_middle` from `main@40d33fc`.
    fn select_middle_baseline(&mut self, number: usize, text: &str) {
        if self.last_kept + 1 == number
            && self.context > 0
            && let Some(next_block) = advance_block(self.block, text)
        {
            self.keep(number, text);
            self.block = next_block;
            self.context -= 1;
            self.follow_up = self.follow_up.saturating_sub(1);
            return;
        }
        if is_error_line(text) {
            let key = self.dedup_key(number, text);
            if self.seen.len() < 512 && self.seen.insert(key) {
                self.start_block(number, text);
                self.keep(number, text);
            } else {
                self.reset_block();
            }
            return;
        }
        if self.last_kept + 1 == number && self.follow_up > 0 {
            self.keep(number, text);
            self.step_follow_up();
        } else {
            self.reset_block();
        }
    }

    fn start_block(&mut self, number: usize, text: &str) {
        let next = self.peek_contiguous_at(0, number + 1);
        self.block = BlockKind::from_head(text, next);
        self.context = MAX_BLOCK_CONTEXT;
        self.follow_up = MAX_FOLLOW_UP;
    }

    fn step_follow_up(&mut self) {
        self.block = BlockKind::Idle;
        self.context = 0;
        self.follow_up = self.follow_up.saturating_sub(1);
    }

    fn dedup_key(&self, number: usize, text: &str) -> String {
        let mut key = normalize_error_identity(text);
        if let Some(next) = self.peek_contiguous_at(0, number + 1)
            && (next.trim_start().starts_with("--> ") || is_assert_continuation(next))
        {
            key.push('\n');
            key.push_str(&normalize_error_identity(next));
            if is_assert_continuation(next)
                && let Some(second) = self.peek_contiguous_at(1, number + 2)
                && is_assert_continuation(second)
            {
                key.push('\n');
                key.push_str(&normalize_error_identity(second));
            }
        }
        key
    }

    fn peek_contiguous_at(&self, offset: usize, expected: usize) -> Option<&str> {
        self.tail
            .get(offset)
            .filter(|(n, _)| *n == expected)
            .map(|(_, s)| s.as_str())
    }

    fn reset_block(&mut self) {
        self.block = BlockKind::Idle;
        self.context = 0;
        self.follow_up = 0;
    }

    fn keep(&mut self, number: usize, text: &str) {
        self.retained += 1;
        self.last_kept = number;
        let skip = number - self.retained;
        if skip != self.jumps.last().map_or(0, |&(_, n)| n) {
            self.jumps.push((self.retained, skip));
        }
        self.head.push_str(text);
    }

    fn finish(mut self) -> (String, Vec<(usize, usize)>) {
        if !self.pending.is_empty() {
            self.row();
        }
        while let Some((number, text)) = self.tail.pop_front() {
            self.keep(number, &text);
        }
        (self.head, self.jumps)
    }
}

fn push_pad(buf: &mut String, rows: usize) {
    for _ in 0..rows {
        buf.push_str(PAD_LINE);
    }
}

fn assert_matches_baseline(input: &str) -> String {
    let mut actual = Window::default();
    actual.push(input);
    let (actual_text, actual_jumps) = actual.finish();

    let mut baseline = BaselineWindow::default();
    baseline.push(input);
    let (baseline_text, baseline_jumps) = baseline.finish();

    assert_eq!(actual_text, baseline_text, "Window output diverged from main@40d33fc");
    assert_eq!(actual_jumps, baseline_jumps, "Window jumps diverged from main@40d33fc");
    assert!(LineMap::new(actual_jumps, actual_text.lines().count()).is_ok());
    actual_text
}

#[test]
fn middle_600_errors_followup_boundary_and_tail_late_errors_match_baseline() {
    let head_pad_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 60;
    let tail_flush_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 40;
    let mut buf = String::with_capacity((head_pad_rows + tail_flush_rows) * PAD_LINE.len() + 64_000);

    push_pad(&mut buf, head_pad_rows);
    for idx in 0..(MAX_SEEN_ERRORS - 1) {
        buf.push_str(&format!("ERROR middle_unique_{idx:04} failed\n"));
        buf.push_str(&format!("plain follow_up_after_{idx:04}\n"));
    }
    // 512th unique error: 2 plain follow-ups fit inside MAX_FOLLOW_UP (3), then the 513th error
    // arrives while follow_up == 1 and MUST NOT leak into follow-up.
    buf.push_str("ERROR middle_unique_0511 failed\n");
    buf.push_str("plain follow_up_512_a\n");
    buf.push_str("plain follow_up_512_b\n");
    buf.push_str("ERROR middle_unique_0512_within_followup failed\n");
    buf.push_str("plain follow_up_after_513_must_drop\n");

    for idx in (MAX_SEEN_ERRORS + 1)..600 {
        buf.push_str(&format!("ERROR middle_unique_{idx:04} failed\n"));
        buf.push_str(PAD_LINE);
    }
    buf.push_str("middle_late status=500 dropped_past_cap\n");
    buf.push_str("middle_late http_status=502 dropped_past_cap\n");
    buf.push_str("middle_late status: failed dropped_past_cap\n");
    buf.push_str("middle_late exit status 1\n");

    // Flush all 600 middle errors through select_middle, then append late tail errors inside the
    // final CAPTURE_BYTES * 3 / 8 tail window.
    push_pad(&mut buf, tail_flush_rows);
    buf.push_str("ERROR tail_late_unique_9999 critical failure\n");
    buf.push_str("tail_late upstream gateway status=500 internal\n");
    buf.push_str("tail_late proxy response http_status=502 bad gateway\n");
    buf.push_str("tail_late worker healthcheck status: failed\n");
    buf.push_str("tail_late command exit status 1\n");
    push_pad(&mut buf, 16);

    let text = assert_matches_baseline(&buf);
    assert!(text.contains("ERROR middle_unique_0000 failed"));
    assert!(text.contains("ERROR middle_unique_0511 failed"));
    assert!(text.contains("plain follow_up_512_a"));
    assert!(text.contains("plain follow_up_512_b"));
    assert!(!text.contains("ERROR middle_unique_0512_within_followup failed"));
    assert!(!text.contains("plain follow_up_after_513_must_drop"));
    assert!(!text.contains("ERROR middle_unique_0599 failed"));
    assert!(text.contains("ERROR tail_late_unique_9999 critical failure"));
    assert!(text.contains("tail_late upstream gateway status=500 internal"));
    assert!(text.contains("tail_late proxy response http_status=502 bad gateway"));
    assert!(text.contains("tail_late worker healthcheck status: failed"));
    assert!(text.contains("tail_late command exit status 1"));
}

#[test]
fn late_http_and_status_errors_under_cap_match_baseline_byte_for_byte() {
    let head_pad_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 60;
    let tail_flush_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 40;
    let mut buf = String::with_capacity((head_pad_rows + tail_flush_rows + 400) * PAD_LINE.len());

    push_pad(&mut buf, head_pad_rows);
    // Late middle errors well below MAX_SEEN_ERRORS = 512.
    buf.push_str("INFO req=8001 status=500 upstream\n");
    push_pad(&mut buf, 20);
    buf.push_str("INFO req=8002 http_status=502 proxy\n");
    push_pad(&mut buf, 20);
    buf.push_str("INFO req=8003 status: failed\n");
    buf.push_str("followup_after_failed exit status 1\n");
    push_pad(&mut buf, 20);
    buf.push_str("standalone_middle exit status 1\n");

    push_pad(&mut buf, tail_flush_rows);
    buf.push_str("tail_standalone exit status 1\n");
    push_pad(&mut buf, 10);

    let text = assert_matches_baseline(&buf);
    assert!(text.contains("INFO req=8001 status=500 upstream"));
    assert!(text.contains("INFO req=8002 http_status=502 proxy"));
    assert!(text.contains("INFO req=8003 status: failed"));
    assert!(text.contains("followup_after_failed exit status 1"));
    assert!(!text.contains("standalone_middle exit status 1"));
    assert!(text.contains("tail_standalone exit status 1"));
}

#[test]
fn cap_512_block_continuation_and_immediate_513th_error_match_baseline() {
    let head_pad_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 60;
    let tail_flush_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 40;
    let mut buf = String::with_capacity((head_pad_rows + tail_flush_rows) * PAD_LINE.len() + 48_000);

    push_pad(&mut buf, head_pad_rows);
    for idx in 0..(MAX_SEEN_ERRORS - 1) {
        buf.push_str(&format!("ERROR cap_block_{idx:04} failed\n"));
        push_pad(&mut buf, 5);
    }
    // 512th error is a multi-line rustc block whose continuations stay kept via advance_block,
    // immediately followed by a 513th HTTP error while follow_up > 0.
    buf.push_str("error[E0308]: mismatched types\n");
    buf.push_str(" --> src/lib.rs:42:9\n");
    buf.push_str("  | expected u64, found &str\n");
    buf.push_str("immediate_513th http_status=502 must_drop\n");
    buf.push_str("after_immediate_513th_plain_must_drop\n");

    push_pad(&mut buf, tail_flush_rows);
    buf.push_str("ERROR final_tail_error_after_block_cap\n");

    let text = assert_matches_baseline(&buf);
    assert!(text.contains("error[E0308]: mismatched types"));
    assert!(text.contains(" --> src/lib.rs:42:9"));
    assert!(text.contains("  | expected u64, found &str"));
    assert!(!text.contains("immediate_513th http_status=502 must_drop"));
    assert!(!text.contains("after_immediate_513th_plain_must_drop"));
    assert!(text.contains("ERROR final_tail_error_after_block_cap"));
}

#[test]
fn chunked_streaming_across_cap_and_tail_matches_baseline() {
    let head_pad_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 40;
    let tail_flush_rows = (CAPTURE_BYTES * 3 / 8) / PAD_LINE.len() + 30;
    let mut buf = String::with_capacity((head_pad_rows + tail_flush_rows) * PAD_LINE.len() + 40_000);

    push_pad(&mut buf, head_pad_rows);
    for idx in 0..550usize {
        buf.push_str(&format!("ERROR stream_err_{idx:04} status=500\n"));
    }
    push_pad(&mut buf, tail_flush_rows);
    buf.push_str("ERROR stream_tail_late http_status=502\n");

    let mut actual = Window::default();
    let mut baseline = BaselineWindow::default();
    for chunk in buf.as_bytes().chunks(137) {
        if let Ok(piece) = std::str::from_utf8(chunk) {
            actual.push(piece);
            baseline.push(piece);
        }
    }
    assert_eq!(actual.finish(), baseline.finish());
}
