//! Bounded excerpts from an already redacted stream, in transcript line order.
use std::collections::{HashMap, HashSet, VecDeque};

use super::diagnostics::{BlockKind, advance_block, is_assert_continuation, is_error_line};
use super::digest::{block_priority, normalize_error_identity};

mod novelty;
mod preceding;

use novelty::{MAX_NOVEL_JUMPS, NOVEL_MIDDLE_CAP, TemplateSketch};
use preceding::{RecentBuffer, can_bridge_blank, classify_anchor, context_limit, peek_body_hint};

pub const CAPTURE_BYTES: usize = 512 * 1024;
pub(super) const LINE_CLIPPED_MARKER: &str = "… [line clipped]";
const HEAD_CAP: usize = CAPTURE_BYTES * 3 / 8;
const MIDDLE_CAP: usize = CAPTURE_BYTES * 5 / 8;
const UNSEEN_FAMILY_BYTE_RESERVE: usize = 32 * 1024;
const MAX_FOLLOW_UP: usize = 3;
const MAX_SEEN_ERRORS: usize = 512;
const MAX_PER_FAMILY_SEEN: usize = 64;
const UNSEEN_FAMILY_SLOTS: usize = 64;
const MAX_MIDDLE_JUMPS: usize = 512;

#[derive(Default)]
pub struct Window {
    head: String,
    tail: VecDeque<(usize, String)>,
    tail_bytes: usize,
    pending: String,
    rows: usize,
    retained: usize,
    last_kept: usize,
    jumps: Vec<(usize, usize)>,
    seen: HashSet<String>,
    family_seen: HashMap<(u8, String), usize>,
    recent: RecentBuffer,
    novelty: TemplateSketch,
    novel_bytes: usize,
    novel_jumps: usize,
    block: BlockKind,
    context: usize,
    follow_up: usize,
    active_unseen_family: bool,
}

impl Window {
    pub fn push(&mut self, chunk: &str) {
        for part in chunk.split_inclusive('\n') {
            let limit = 16 * 1024;
            if self.pending.len() <= limit {
                let end = part.floor_char_boundary((limit - self.pending.len()).min(part.len()));
                self.pending.push_str(part.get(..end).unwrap_or(""));
                if end < part.len() { self.pending.push_str(LINE_CLIPPED_MARKER); }
            }
            if part.ends_with('\n') {
                if !self.pending.ends_with('\n') { self.pending.push('\n'); }
                self.row();
            }
        }
    }

    fn row(&mut self) {
        self.rows += 1;
        let line = std::mem::take(&mut self.pending);
        self.tail_bytes += line.len();
        self.tail.push_back((self.rows, line));
        while self.tail_bytes > HEAD_CAP {
            let Some((number, text)) = self.tail.pop_front() else { break };
            self.tail_bytes -= text.len();
            if self.head.len() + text.len() <= HEAD_CAP && self.retained + 1 == number {
                self.keep_head(number, &text);
            } else if self.head.len() + text.len() <= MIDDLE_CAP {
                self.select_middle(number, &text);
            } else {
                self.drop_error();
            }
        }
    }

    fn keep_head(&mut self, number: usize, text: &str) {
        self.novelty.observe(text);
        self.keep(number, text);
        if self.context > 0 && let Some(next_block) = advance_block(self.block, text) {
            self.block = next_block;
            self.context -= 1;
            self.follow_up = self.follow_up.saturating_sub(1);
            return;
        }
        if self.context > 0 && can_bridge_blank(self.block, text, self.peek_contiguous(number + 1)) {
            self.context -= 1;
            self.follow_up = self.follow_up.saturating_sub(1);
            return;
        }
        if is_error_line(text) {
            self.start_block(number, text, false);
            return;
        }
        self.step_follow_up();
    }

    fn select_middle(&mut self, number: usize, text: &str) {
        let cap = error_caps(self.active_unseen_family).1;
        if self.last_kept + 1 == number && self.context > 0 && self.head.len() + text.len() <= cap {
            if let Some(next_block) = advance_block(self.block, text) {
                self.novelty.observe(text);
                self.keep(number, text);
                self.block = next_block;
                self.context -= 1;
                self.follow_up = self.follow_up.saturating_sub(1);
                return;
            }
            if can_bridge_blank(self.block, text, self.peek_contiguous(number + 1)) {
                self.keep(number, text);
                self.context -= 1;
                self.follow_up = self.follow_up.saturating_sub(1);
                return;
            }
        }
        if is_error_line(text) {
            self.select_middle_error(number, text);
            return;
        }
        if self.last_kept + 1 == number && self.follow_up > 0 && self.head.len() + text.len() <= cap {
            self.novelty.observe(text);
            self.keep(number, text);
            self.step_follow_up();
            return;
        }
        self.reset_block();
        if !self.try_keep_novel(number, text) {
            self.recent.push(number, text);
        }
    }

    fn select_middle_error(&mut self, number: usize, text: &str) {
        if self.seen.len() >= MAX_SEEN_ERRORS {
            self.drop_error();
            return;
        }
        let next = self.peek_contiguous(number + 1);
        let kind = BlockKind::from_head(text, next);
        let body_hint = peek_body_hint(&self.tail, kind, number);
        let family = block_priority(kind, text, body_hint);
        let family_count = self.family_seen.get(&family).copied().unwrap_or(0);
        let unseen = family_count == 0;
        let (slot_cap, byte_cap, jump_cap) = error_caps(unseen);
        let needs_jump = self.last_kept + 1 != number;
        let fits = self.seen.len() < slot_cap
            && family_count < MAX_PER_FAMILY_SEEN
            && self.head.len() + text.len() <= byte_cap
            && (!needs_jump || self.jumps.len() < jump_cap);
        if !fits || !self.seen.insert(self.dedup_key(number, text, body_hint)) {
            self.drop_error();
            return;
        }
        *self.family_seen.entry(family).or_insert(0) += 1;
        if let Some(anchor) = classify_anchor(text) {
            let prev_budget = byte_cap.saturating_sub(self.head.len() + text.len());
            for (prev_num, prev_text) in self.recent.take_for_anchor(anchor, number, prev_budget) {
                self.novelty.observe(&prev_text);
                self.keep(prev_num, &prev_text);
            }
        }
        self.start_block(number, text, unseen);
        self.keep(number, text);
    }

    fn try_keep_novel(&mut self, number: usize, text: &str) -> bool {
        if text.trim().is_empty() { return false; }
        let bridge_len = self.recent.peek_single_blank_len(self.last_kept, number);
        let total_bytes = bridge_len.unwrap_or(0) + text.len();
        let adds_jump = bridge_len.is_none() && self.last_kept + 1 != number;
        let (_, byte_cap, jump_cap) = error_caps(false);
        if self.novel_bytes + total_bytes > NOVEL_MIDDLE_CAP
            || self.head.len() + total_bytes > byte_cap
            || (adds_jump && (self.novel_jumps >= MAX_NOVEL_JUMPS || self.jumps.len() >= jump_cap))
            || !self.novelty.observe_is_novel(text)
        { return false; }
        if let Some((blank_num, blank_text)) = self.recent.take_single_blank(self.last_kept, number) {
            self.keep(blank_num, &blank_text);
        }
        self.keep(number, text);
        self.novel_bytes += total_bytes;
        self.novel_jumps += usize::from(adds_jump);
        true
    }

    fn start_block(&mut self, number: usize, text: &str, unseen_family: bool) {
        self.block = BlockKind::from_head(text, self.peek_contiguous(number + 1));
        self.context = context_limit(self.block);
        self.follow_up = MAX_FOLLOW_UP;
        self.active_unseen_family = unseen_family;
    }

    fn step_follow_up(&mut self) {
        self.block = BlockKind::Idle;
        self.context = 0;
        self.follow_up = self.follow_up.saturating_sub(1);
    }

    fn dedup_key(&self, number: usize, text: &str, body_hint: Option<&str>) -> String {
        let mut key = normalize_error_identity(text);
        if let Some(hint) = body_hint {
            key.push('\n');
            key.push_str(&normalize_error_identity(hint));
            return key;
        }
        if let Some(next) = self.peek_contiguous(number + 1)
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

    fn peek_contiguous(&self, expected: usize) -> Option<&str> { self.peek_contiguous_at(0, expected) }
    fn peek_contiguous_at(&self, offset: usize, expected: usize) -> Option<&str> {
        self.tail.get(offset).filter(|(n, _)| *n == expected).map(|(_, s)| s.as_str())
    }
    fn drop_error(&mut self) { self.reset_block(); self.recent.clear(); }
    fn reset_block(&mut self) {
        self.block = BlockKind::Idle;
        self.context = 0;
        self.follow_up = 0;
        self.active_unseen_family = false;
    }
    fn keep(&mut self, number: usize, text: &str) {
        self.recent.clear();
        self.retained += 1;
        self.last_kept = number;
        let skip = number - self.retained;
        if skip != self.jumps.last().map_or(0, |&(_, n)| n) { self.jumps.push((self.retained, skip)); }
        self.head.push_str(text);
    }
    #[must_use]
    pub fn finish(mut self) -> (String, Vec<(usize, usize)>) {
        if !self.pending.is_empty() { self.row(); }
        while let Some((number, text)) = self.tail.pop_front() { self.keep(number, &text); }
        (self.head, self.jumps)
    }
}

const fn error_caps(unseen_family: bool) -> (usize, usize, usize) {
    if unseen_family {
        (MAX_SEEN_ERRORS, MIDDLE_CAP, MAX_MIDDLE_JUMPS)
    } else {
        (
            MAX_SEEN_ERRORS - UNSEEN_FAMILY_SLOTS,
            MIDDLE_CAP - UNSEEN_FAMILY_BYTE_RESERVE,
            MAX_MIDDLE_JUMPS - UNSEEN_FAMILY_SLOTS,
        )
    }
}

#[derive(Default, Debug, Clone)]
pub struct LineMap(Vec<(usize, usize)>);

impl LineMap {
    pub fn new(jumps: Vec<(usize, usize)>, rows: usize) -> Result<Self, &'static str> {
        if jumps.len() > 513 { return Err("too many transcript gaps"); }
        let (mut last, mut delta) = (0, 0);
        for &(row, skip) in &jumps {
            if row <= last || row > rows || skip <= delta || rows.checked_add(skip).is_none() {
                return Err("invalid transcript coordinates");
            }
            (last, delta) = (row, skip);
        }
        Ok(Self(jumps))
    }
    pub(super) fn has_gaps(&self) -> bool { !self.0.is_empty() }
    /// A smaller store budget can drop a whole segment after capture.
    pub(super) fn retained(mut self, count: usize) -> Self {
        let visible = self.0.partition_point(|&(at, _)| at <= count);
        self.0.truncate(visible);
        self
    }
    fn skipped(&self, n: usize) -> usize {
        self.0.get(..n).and_then(<[_]>::last).map_or(0, |&(_, skip)| skip)
    }
    pub(super) fn bounds(&self, first: usize, last: usize, count: usize) -> (usize, usize) {
        let offset = |number| {
            let n = self.0.partition_point(|&(at, skip)| at + skip <= number);
            let end = self.0.get(n).map_or(count, |&(at, _)| at - 1);
            end.min(number - self.skipped(n))
        };
        (offset(first - 1) + 1, offset(last))
    }
    /// Exclusive retained row offsets at capture gaps, followed by the end.
    pub(super) fn segment_ends(&self, rows: usize) -> impl Iterator<Item = usize> {
        self.0.iter().map(|&(at, _)| at - 1).chain(std::iter::once(rows))
    }
    /// Expand a verified, uninterrupted match only within its retained segment.
    pub(super) fn neighbors(&self, first: usize, last: usize, radius: usize, count: usize) -> (usize, usize) {
        let n = self.0.partition_point(|&(at, _)| at <= first);
        let left = self.0.get(..n).and_then(<[_]>::last).map_or(1, |&(at, _)| at);
        let right = self.0.get(n).map_or(count, |&(at, _)| at - 1);
        (first.saturating_sub(radius).max(left), last.saturating_add(radius).min(right))
    }
    pub(super) fn ranges(&self, count: usize) -> String {
        let mut bounds = String::new();
        let mut first = 1;
        for &(at, _) in &self.0 {
            if at > count { break; }
            if at > first {
                bounds.push_str(&format!("{}..={}, ", self.source(first), self.source(at - 1)));
            }
            first = at;
        }
        bounds.push_str(&format!("{}..={}", self.source(first), self.source(count)));
        bounds
    }
    pub(super) fn source(&self, row: usize) -> usize {
        let n = self.0.partition_point(|&(at, _)| at <= row);
        row.saturating_add(self.skipped(n))
    }
}

#[cfg(test)]
mod perf_tests;
