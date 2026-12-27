//! Bounded 6-line contiguous preceding buffer, structured anchor classifier, and blank-line bridge
//! for `Window::select_middle`.

use std::collections::VecDeque;

use super::super::diagnostics::{
    BlockKind, advance_block, is_js_test_continuation, is_pytest_error_line,
    is_pytest_footer_location, is_rust_panic_header, is_rust_test_stdout_header,
};

const MAX_RECENT_LINES: usize = 6;
const MAX_RECENT_LINE_BYTES: usize = 2048;

const MAX_GENERIC_CONTEXT: usize = 10;
const MAX_STRUCTURED_CONTEXT: usize = 48;
const MAX_TRACEBACK_CONTEXT: usize = 72;

/// Structured diagnostic anchors allowed to flush relevant preceding context from `RecentBuffer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrecedingAnchor {
    Pytest,
    RustPanic,
    GoFail,
    JsAssert,
    PythonException,
}

/// Contiguous ring buffer of dropped lines strictly after `Window::last_kept`.
#[derive(Default)]
pub(super) struct RecentBuffer {
    rows: VecDeque<(usize, String)>,
}

impl RecentBuffer {
    pub(super) fn clear(&mut self) {
        self.rows.clear();
    }

    pub(super) fn push(&mut self, number: usize, text: &str) {
        if text.len() > MAX_RECENT_LINE_BYTES {
            self.rows.clear();
            return;
        }
        if self.rows.back().is_some_and(|(n, _)| *n + 1 != number) {
            self.rows.clear();
        }
        if self.rows.len() == MAX_RECENT_LINES {
            let _ = self.rows.pop_front();
        }
        self.rows.push_back((number, text.to_owned()));
    }

    pub(super) fn peek_single_blank_len(&self, last_kept: usize, number: usize) -> Option<usize> {
        if last_kept + 2 != number || self.rows.len() != 1 {
            return None;
        }
        self.rows
            .front()
            .filter(|(n, s)| *n == last_kept + 1 && s.trim().is_empty())
            .map(|(_, s)| s.len())
    }

    pub(super) fn take_single_blank(
        &mut self,
        last_kept: usize,
        number: usize,
    ) -> Option<(usize, String)> {
        self.peek_single_blank_len(last_kept, number)?;
        self.rows.pop_front()
    }

    pub(super) fn take_for_anchor(
        &mut self,
        anchor: PrecedingAnchor,
        error_number: usize,
        max_bytes: usize,
    ) -> Vec<(usize, String)> {
        if !self
            .rows
            .back()
            .is_some_and(|(n, _)| *n + 1 == error_number)
        {
            return Vec::new();
        }
        let Some(mut start) = find_anchor_start(&self.rows, anchor) else {
            return Vec::new();
        };
        let mut total_bytes: usize = self.rows.iter().skip(start).map(|(_, s)| s.len()).sum();
        while start < self.rows.len() && total_bytes > max_bytes {
            if let Some((_, dropped)) = self.rows.get(start) {
                total_bytes = total_bytes.saturating_sub(dropped.len());
            }
            start += 1;
        }
        if start >= self.rows.len() {
            return Vec::new();
        }
        let out: Vec<(usize, String)> = self.rows.drain(start..).collect();
        self.rows.clear();
        out
    }
}

pub(super) fn classify_anchor(line: &str) -> Option<PrecedingAnchor> {
    let trimmed = line.trim();
    if is_pytest_error_line(line) {
        Some(PrecedingAnchor::Pytest)
    } else if is_rust_panic_header(trimmed) || trimmed.starts_with("note: test did not panic") {
        Some(PrecedingAnchor::RustPanic)
    } else if BlockKind::parse_go_fail_name(trimmed).is_some() {
        Some(PrecedingAnchor::GoFail)
    } else if trimmed.starts_with("AssertionError") || trimmed.starts_with("expect(") {
        Some(PrecedingAnchor::JsAssert)
    } else if BlockKind::is_strict_python_exception(trimmed) {
        Some(PrecedingAnchor::PythonException)
    } else {
        None
    }
}

pub(super) const fn context_limit(block: BlockKind) -> usize {
    match block {
        BlockKind::Traceback => MAX_TRACEBACK_CONTEXT,
        BlockKind::Rustc
        | BlockKind::RustcNote
        | BlockKind::PanicHeader
        | BlockKind::Assert
        | BlockKind::PytestError
        | BlockKind::JsTestFailure => MAX_STRUCTURED_CONTEXT,
        BlockKind::Idle | BlockKind::TracebackDone | BlockKind::Generic => MAX_GENERIC_CONTEXT,
    }
}

pub(super) fn can_bridge_blank(block: BlockKind, text: &str, next: Option<&str>) -> bool {
    let Some(after) = next.filter(|_| text.trim().is_empty()) else {
        return false;
    };
    match block {
        BlockKind::PytestError => {
            is_pytest_error_line(after) || is_pytest_footer_location(after.trim())
        }
        BlockKind::JsTestFailure | BlockKind::Assert => is_js_test_continuation(after),
        BlockKind::Idle
        | BlockKind::Rustc
        | BlockKind::RustcNote
        | BlockKind::PanicHeader
        | BlockKind::Traceback
        | BlockKind::TracebackDone
        | BlockKind::Generic => false,
    }
}

/// Peeks lookahead lines in `tail` for `PanicHeader` message or `Traceback` terminal exception.
pub(super) fn peek_body_hint(
    tail: &VecDeque<(usize, String)>,
    kind: BlockKind,
    number: usize,
) -> Option<&str> {
    let peek = |offset: usize| {
        tail.get(offset)
            .filter(|(n, _)| *n == number + 1 + offset)
            .map(|(_, s)| s.as_str())
    };
    match kind {
        BlockKind::PanicHeader => peek(0),
        BlockKind::Traceback => {
            let mut state = BlockKind::Traceback;
            for offset in 0..MAX_TRACEBACK_CONTEXT {
                let line = peek(offset)?;
                let next_state = advance_block(state, line)?;
                if next_state == BlockKind::TracebackDone {
                    return Some(line);
                }
                state = next_state;
            }
            None
        }
        BlockKind::Idle
        | BlockKind::Rustc
        | BlockKind::RustcNote
        | BlockKind::Assert
        | BlockKind::TracebackDone
        | BlockKind::PytestError
        | BlockKind::JsTestFailure
        | BlockKind::Generic => None,
    }
}

fn find_anchor_start(rows: &VecDeque<(usize, String)>, anchor: PrecedingAnchor) -> Option<usize> {
    match anchor {
        PrecedingAnchor::Pytest => find_pytest_start(rows),
        PrecedingAnchor::RustPanic => find_rust_stdout_start(rows),
        PrecedingAnchor::GoFail => find_go_start(rows),
        PrecedingAnchor::JsAssert => find_js_start(rows),
        PrecedingAnchor::PythonException => find_python_file_start(rows),
    }
}

fn find_pytest_start(rows: &VecDeque<(usize, String)>) -> Option<usize> {
    let mut best = None;
    for idx in (0..rows.len()).rev() {
        let Some((_, line)) = rows.get(idx) else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || is_pytest_frame_sep(trimmed) {
            continue;
        }
        if is_pytest_banner(trimmed) {
            return Some(idx);
        }
        if line.starts_with("> ")
            || line.starts_with("    ")
            || is_caret_line(trimmed)
            || is_py_frame_loc(trimmed)
        {
            best = Some(idx);
            continue;
        }
        break;
    }
    best
}

fn find_rust_stdout_start(rows: &VecDeque<(usize, String)>) -> Option<usize> {
    (0..rows.len()).rev().find(|&idx| {
        rows.get(idx)
            .is_some_and(|(_, line)| is_rust_test_stdout_header(line))
    })
}

fn find_go_start(rows: &VecDeque<(usize, String)>) -> Option<usize> {
    let mut best = None;
    let mut has_go_anchor = false;
    for idx in (0..rows.len()).rev() {
        let Some((_, line)) = rows.get(idx) else {
            break;
        };
        let trimmed = line.trim();
        if BlockKind::parse_go_run_name(trimmed).is_some()
            || BlockKind::parse_go_resume_name(trimmed).is_some()
        {
            return Some(idx);
        }
        if BlockKind::parse_go_test_loc(line).is_some() {
            best = Some(idx);
            has_go_anchor = true;
        } else if (line.starts_with("    ") || line.starts_with('\t')) && !trimmed.is_empty() {
            best = Some(idx);
        } else {
            break;
        }
    }
    has_go_anchor.then_some(best).flatten()
}

fn find_js_start(rows: &VecDeque<(usize, String)>) -> Option<usize> {
    let mut best = None;
    for idx in (0..rows.len()).rev() {
        let Some((_, line)) = rows.get(idx) else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("● ")
            || trimmed.starts_with("× ")
            || trimmed.starts_with("✕ ")
            || trimmed.starts_with("FAIL ")
        {
            return Some(idx);
        }
        if is_js_test_continuation(line) {
            best = Some(idx);
        } else {
            break;
        }
    }
    best
}

fn find_python_file_start(rows: &VecDeque<(usize, String)>) -> Option<usize> {
    for idx in (0..rows.len()).rev() {
        let Some((_, line)) = rows.get(idx) else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.starts_with("File \"") {
            return Some(idx);
        }
        if !trimmed.is_empty() && !line.starts_with("  ") && !line.starts_with('\t') {
            break;
        }
    }
    None
}

fn is_pytest_banner(trimmed: &str) -> bool {
    trimmed.len() >= 6 && trimmed.starts_with("__") && trimmed.ends_with("__")
}

fn is_pytest_frame_sep(trimmed: &str) -> bool {
    trimmed.len() >= 5 && trimmed.bytes().all(|b| b == b'_' || b == b' ')
}

fn is_caret_line(trimmed: &str) -> bool {
    !trimmed.is_empty() && trimmed.bytes().all(|b| matches!(b, b'^' | b'~' | b' '))
}

fn is_py_frame_loc(trimmed: &str) -> bool {
    let Some((path, rest)) = trimmed.split_once(':') else {
        return false;
    };
    let digits = rest.split(':').next().unwrap_or("");
    path.ends_with(".py")
        && !path.contains(char::is_whitespace)
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
}
