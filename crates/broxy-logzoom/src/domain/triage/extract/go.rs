use std::collections::BTreeMap;

use super::{BlockKind, LineSpan, MAX_BLOCK_SCAN, RepoLoc, SourceLoc, is_error_line};

const MAX_GO_ORPHAN_BACK: usize = 6;
const MAX_GO_PANIC_SCAN: usize = 64;
const MAX_GO_TRACKED_TESTS: usize = 256;

/// Per-segment Go test ownership state tracking `=== RUN`, `=== PAUSE`, `=== CONT`, `=== NAME`,
/// `--- PASS:`, `--- SKIP:`, and non-verbose forward `--- FAIL:` bodies without cross-test theft.
#[derive(Default)]
pub(in super::super) struct GoSegmentState {
    active: Option<String>,
    locs: BTreeMap<String, RepoLoc>,
    saw_control: bool,
    orphan_barrier: usize,
}

impl GoSegmentState {
    pub(in super::super) fn observe_line(&mut self, idx: usize, line: &str) {
        let trimmed = line.trim();
        if let Some(name) = BlockKind::parse_go_run_name(trimmed) {
            self.saw_control = true;
            let _ = self.locs.remove(name);
            self.active = Some(name.to_owned());
        } else if let Some(name) = BlockKind::parse_go_resume_name(trimmed) {
            self.saw_control = true;
            self.active = Some(name.to_owned());
        } else if let Some(name) = BlockKind::parse_go_non_fail_done(trimmed) {
            self.saw_control = true;
            let _ = self.locs.remove(name);
            if self.active.as_deref() == Some(name) {
                self.active = None;
            }
        } else if BlockKind::is_go_package_boundary(trimmed) {
            self.saw_control = true;
            self.active = None;
            self.locs.clear();
        } else if BlockKind::parse_go_fail_name(trimmed).is_some() {
            self.active = None;
        } else if BlockKind::is_go_control_header(trimmed) {
            self.saw_control = true;
            self.active = None;
        } else if trimmed.starts_with("goroutine ") && trimmed.ends_with("]:") {
            self.active = None;
        } else if idx >= self.orphan_barrier
            && let Some(owner) = &self.active
            && let Some(loc) = extract_go_test_loc(line)
            && (self.locs.len() < MAX_GO_TRACKED_TESTS || self.locs.contains_key(owner))
        {
            let _ = self.locs.insert(owner.clone(), loc);
        }
    }
    pub(in super::super) fn resolve_go_fail(
        &mut self,
        buf: &str,
        seg: &[LineSpan],
        idx: usize,
        claimed_end: usize,
        test_name: &str,
    ) -> Option<SourceLoc> {
        let allow_orphan = !self.saw_control;
        self.saw_control = true;
        self.active = None;
        let (forward_loc, body_end) = scan_go_fail_forward_body(buf, seg, idx);
        if body_end > idx + 1 {
            self.orphan_barrier = self.orphan_barrier.max(body_end);
        }
        let owned = self.locs.remove(test_name);
        if let Some(loc) = forward_loc.or(owned) {
            return Some(loc.into_source_loc());
        }
        allow_orphan
            .then(|| find_orphan_go_test_loc(buf, seg, claimed_end.max(self.orphan_barrier), idx))
            .flatten()
            .map(RepoLoc::into_source_loc)
    }
}

fn scan_go_fail_forward_body(buf: &str, seg: &[LineSpan], idx: usize) -> (Option<RepoLoc>, usize) {
    let fail_indent = seg
        .get(idx)
        .map_or(0, |s| BlockKind::leading_ws_len(s.text(buf)));
    let (mut cur, mut scanned, mut loc) = (idx + 1, 0usize, None);
    while scanned < MAX_BLOCK_SCAN
        && let Some(&span) = seg.get(cur)
    {
        let next = span.text(buf);
        let trimmed = next.trim();
        if trimmed.is_empty()
            || BlockKind::leading_ws_len(next) <= fail_indent
            || BlockKind::is_go_control_header(trimmed)
        {
            break;
        }
        if let Some(found) = extract_go_test_loc(next) {
            loc = Some(found);
        }
        cur += 1;
        scanned += 1;
    }
    (loc, cur)
}

fn find_orphan_go_test_loc(
    buf: &str,
    seg: &[LineSpan],
    floor: usize,
    idx: usize,
) -> Option<RepoLoc> {
    let (stop, mut cur, mut steps) = (floor.min(idx), idx, 0usize);
    while cur > stop && steps < MAX_GO_ORPHAN_BACK {
        cur -= 1;
        steps += 1;
        let prev = seg.get(cur)?.text(buf);
        if prev.trim().is_empty()
            || !(prev.starts_with("    ") || prev.starts_with('\t'))
            || is_error_line(prev)
        {
            break;
        }
        if let Some(loc) = extract_go_test_loc(prev) {
            return Some(loc);
        }
    }
    None
}

fn extract_go_test_loc(line: &str) -> Option<RepoLoc> {
    let (raw_path, line_no) = BlockKind::parse_go_test_loc(line)?;
    RepoLoc::new(raw_path, line_no, None)
}
pub(in super::super) fn scan_go_panic_loc(
    buf: &str,
    seg: &[LineSpan],
    idx: usize,
) -> Option<RepoLoc> {
    if !seg.get(idx)?.text(buf).trim().starts_with("panic:") {
        return None;
    }
    let mut header_idx = None;
    for offset in 1..=3 {
        let trimmed = seg.get(idx + offset)?.text(buf).trim();
        if trimmed.starts_with("goroutine ") && trimmed.ends_with("]:") {
            header_idx = Some(idx + offset);
            break;
        }
        if !trimmed.is_empty() && !trimmed.starts_with("[signal ") {
            break;
        }
    }
    let start = header_idx? + 1;
    for offset in 0..MAX_GO_PANIC_SCAN {
        let Some(text) = seg.get(start + offset).map(|s| s.text(buf)) else {
            break;
        };
        if text.trim().is_empty() {
            break;
        }
        if text.starts_with('\t')
            && let Some(tok) = text.split_whitespace().next()
            && let Some((raw_path, digits)) = tok.rsplit_once(':')
            && raw_path.ends_with(".go")
            && let Ok(line_no) = digits.parse::<usize>()
            && let Some(loc) = RepoLoc::new(raw_path, line_no, None)
        {
            return Some(loc);
        }
    }
    None
}
