//! Lossless compressed block-RAM streaming capture (`CaptureArchive`) with bounded budgets,
//! format-independent novelty/error retention, and exact `LineMap` gap preservation.

use std::borrow::Cow;
use std::collections::HashSet;

use broxy_vault::Zeroizing;

pub mod blocks;
pub mod lz;
pub use blocks::{BLOCK_RAW_TARGET, BlockLog, MAX_ARCHIVE_RAW_BYTES};

use blocks::CompressedBlock;
use super::ansi::Ansi;
use super::diagnostics::is_error_line;
use super::window::{CAPTURE_BYTES, LINE_CLIPPED_MARKER, LineMap, Window};

const MAX_LINE_BYTES: usize = 16 * 1024;
const MIN_BLOCK_TARGET: usize = 1024;
const MAX_NOVEL_SKELETONS: usize = 2048;
const MAX_ARCHIVE_GAPS: usize = 512;
const MAX_LINE_MAP_JUMPS: usize = 513;

/// Finished capture product pairing the compressed block archive with a bounded display excerpt.
#[derive(Debug, Clone)]
pub struct CapturedArchive {
    pub block_log: BlockLog,
    pub excerpt: String,
    pub excerpt_jumps: Vec<(usize, usize)>,
    pub truncated: bool,
}

#[derive(Default)]
struct ActiveBlock {
    text: String,
    first_line: usize,
    lines: usize,
    has_error: bool,
    has_novelty: bool,
}

/// Streaming RAM-bounded compressed capture sink replacing lossy uncompressed `Window` storage.
pub struct CaptureArchive {
    ram_cap: usize,
    raw_cap: usize,
    block_target: usize,
    ansi: Ansi,
    blocks: Vec<CompressedBlock>,
    ram_bytes: usize,
    raw_bytes: usize,
    active: ActiveBlock,
    pending: String,
    total_rows: usize,
    novel_skeletons: HashSet<u64>,
    evicted: bool,
    clipped_any: bool,
}

impl Default for CaptureArchive {
    fn default() -> Self { Self::new() }
}

impl CaptureArchive {
    /// Creates a streaming archive bounded to `CAPTURE_BYTES` (`512 KiB`) RAM and `8 MiB` raw.
    #[must_use]
    pub fn new() -> Self { Self::with_caps(CAPTURE_BYTES, MAX_ARCHIVE_RAW_BYTES) }

    /// Creates a streaming archive with explicit RAM and uncompressed raw byte limits.
    #[must_use]
    pub fn with_caps(ram_cap: usize, raw_cap: usize) -> Self {
        let block_target = BLOCK_RAW_TARGET.min((ram_cap / 4).max(MIN_BLOCK_TARGET));
        Self {
            ram_cap, raw_cap, block_target, ansi: Ansi::default(), blocks: Vec::new(),
            ram_bytes: 0, raw_bytes: 0, active: ActiveBlock::default(), pending: String::new(),
            total_rows: 0, novel_skeletons: HashSet::new(), evicted: false, clipped_any: false,
        }
    }

    /// Feeds one redacted UTF-8 chunk into the compressed block stream.
    pub fn push(&mut self, chunk: &str) {
        if chunk.is_empty() { return; }
        let cleaned: Cow<'_, str> = if matches!(self.ansi, Ansi::Text) && !chunk.contains('\x1b') {
            Cow::Borrowed(chunk)
        } else {
            Cow::Owned(self.ansi.push(chunk))
        };
        for part in cleaned.split_inclusive('\n') {
            self.push_line_part(part);
        }
    }

    /// Finalizes any trailing line and active block, returning the compressed [`BlockLog`]
    /// and a bounded `<= CAPTURE_BYTES` excerpt for first-answer digest/triage rendering.
    #[must_use]
    pub fn finish(mut self) -> CapturedArchive {
        if !self.pending.is_empty() { self.commit_pending_line(); }
        self.flush_active_block();
        self.enforce_budgets();
        let truncated = self.evicted || self.clipped_any;
        let block_log = BlockLog::from_blocks(self.blocks, self.total_rows, truncated);
        let (excerpt, excerpt_jumps) = block_log.build_bounded_excerpt();
        CapturedArchive { block_log, excerpt, excerpt_jumps, truncated }
    }

    fn push_line_part(&mut self, part: &str) {
        if self.pending.len() <= MAX_LINE_BYTES {
            let avail = MAX_LINE_BYTES.saturating_sub(self.pending.len());
            let end = part.floor_char_boundary(avail.min(part.len()));
            if let Some(head) = part.get(..end) { self.pending.push_str(head); }
            if end < part.len() {
                self.pending.push_str(LINE_CLIPPED_MARKER);
                self.clipped_any = true;
            }
        }
        if part.ends_with('\n') {
            if !self.pending.ends_with('\n') { self.pending.push('\n'); }
            self.commit_pending_line();
        }
    }

    fn commit_pending_line(&mut self) {
        self.total_rows = self.total_rows.saturating_add(1);
        let line = std::mem::take(&mut self.pending);
        if self.active.lines == 0 { self.active.first_line = self.total_rows; }
        if !self.active.has_error && is_error_line(&line) { self.active.has_error = true; }
        if self.novel_skeletons.len() < MAX_NOVEL_SKELETONS
            && self.novel_skeletons.insert(skeleton_hash(&line))
        {
            self.active.has_novelty = true;
        }
        self.active.text.push_str(&line);
        self.active.lines = self.active.lines.saturating_add(1);
        if self.active.text.len() >= self.block_target {
            self.flush_active_block();
            self.enforce_budgets();
        }
    }

    fn flush_active_block(&mut self) {
        if self.active.lines == 0 { return; }
        let active = std::mem::take(&mut self.active);
        let block = CompressedBlock::encode(
            active.first_line, active.lines, active.text, active.has_error, active.has_novelty,
        );
        self.ram_bytes = self.ram_bytes.saturating_add(block.ram_bytes());
        self.raw_bytes = self.raw_bytes.saturating_add(block.raw_len);
        self.blocks.push(block);
    }

    fn enforce_budgets(&mut self) {
        while self.exceeds_budget() && self.blocks.len() > 2 {
            let victim = self.select_victim();
            self.remove_block(victim);
        }
        while self.exceeds_budget() && self.blocks.len() > 1 {
            self.remove_block(0);
        }
        while self.count_gaps() > MAX_ARCHIVE_GAPS && self.blocks.len() > 2 {
            let victim = self.find_gap_adjacent(1, self.blocks.len() - 1).unwrap_or(1);
            self.remove_block(victim);
        }
    }

    fn exceeds_budget(&self) -> bool {
        self.ram_bytes.saturating_add(self.active.text.len()) > self.ram_cap
            || self.raw_bytes.saturating_add(self.active.text.len()) > self.raw_cap
    }

    fn remove_block(&mut self, idx: usize) {
        if idx >= self.blocks.len() { return; }
        let removed = self.blocks.remove(idx);
        self.ram_bytes = self.ram_bytes.saturating_sub(removed.ram_bytes());
        self.raw_bytes = self.raw_bytes.saturating_sub(removed.raw_len);
        self.evicted = true;
    }

    fn select_victim(&self) -> usize {
        let (start, end) = self.evictable_range();
        if self.count_gaps() >= MAX_ARCHIVE_GAPS {
            let in_mid = self.find_gap_adjacent(start, end);
            return in_mid
                .or_else(|| self.find_gap_adjacent(1, self.blocks.len().saturating_sub(1)))
                .unwrap_or(start);
        }
        let slice = self.blocks.get(start..end).unwrap_or(&[]);
        let plain = slice.iter().position(|b| !b.has_error && !b.has_novelty);
        let chosen = plain.or_else(|| slice.iter().position(|b| !b.has_error));
        chosen.map_or(start, |rel| start + rel)
    }

    fn evictable_range(&self) -> (usize, usize) {
        let (len, p_ram, p_raw) = (self.blocks.len(), self.ram_cap / 4, self.raw_cap / 4);
        let head = protected_count(self.blocks.iter(), p_ram, p_raw);
        let tail = len.saturating_sub(protected_count(self.blocks.iter().rev(), p_ram, p_raw));
        if head < tail { (head, tail) } else { (1, len.saturating_sub(1)) }
    }

    fn find_gap_adjacent(&self, start: usize, end: usize) -> Option<usize> {
        let (mut non_err, mut any) = (None, None);
        for idx in start..end {
            let Some(block) = self.blocks.get(idx) else { continue };
            if !self.is_adjacent_to_gap(idx) { continue; }
            if !block.has_error && !block.has_novelty { return Some(idx); }
            if !block.has_error { non_err.get_or_insert(idx); }
            any.get_or_insert(idx);
        }
        non_err.or(any)
    }

    fn count_gaps(&self) -> usize {
        let head = usize::from(self.blocks.first().is_some_and(|b| b.first_source_line > 1));
        head + self.blocks.windows(2).filter(|w| matches!(w, [p, c] if !p.contiguous_with(c))).count()
    }

    fn is_adjacent_to_gap(&self, idx: usize) -> bool {
        let Some(curr) = self.blocks.get(idx) else { return false };
        let before = idx.checked_sub(1).and_then(|i| self.blocks.get(i))
            .map_or(curr.first_source_line > 1, |prev| !prev.contiguous_with(curr));
        let after = self.blocks.get(idx + 1).is_some_and(|next| !curr.contiguous_with(next));
        before || after
    }
}

impl BlockLog {
    /// Builds a `<= CAPTURE_BYTES` display excerpt and exact source-coordinate jump table.
    #[must_use]
    pub fn build_bounded_excerpt(&self) -> (String, Vec<(usize, usize)>) {
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        if self.raw_bytes() <= CAPTURE_BYTES {
            let mut out = String::with_capacity(self.raw_bytes());
            for idx in 0..self.blocks.len() {
                if let Ok(text) = self.decompress_block(idx, &mut scratch) { out.push_str(text); }
            }
            return (out, self.jumps());
        }
        let mut window = Window::default();
        for idx in 0..self.blocks.len() {
            if let Ok(text) = self.decompress_block(idx, &mut scratch) { window.push(text); }
        }
        let (excerpt, local_jumps) = window.finish();
        let full_map = self.line_map();
        if !full_map.has_gaps() { return (excerpt, local_jumps); }
        compose_excerpt_jumps(&full_map, local_jumps, excerpt.lines().count())
            .map_or_else(|| self.build_head_tail_excerpt(&mut scratch), |jumps| (excerpt, jumps))
    }

    fn build_head_tail_excerpt(&self, scratch: &mut Vec<u8>) -> (String, Vec<(usize, usize)>) {
        let (mut head_end, mut bytes) = (0usize, 0usize);
        for (idx, b) in self.blocks.iter().enumerate() {
            let cont = idx == 0 || self.blocks.get(idx - 1).is_some_and(|p| p.contiguous_with(b));
            if idx > 0 && (!cont || bytes.saturating_add(b.raw_len) > CAPTURE_BYTES / 2) { break; }
            (bytes, head_end) = (bytes.saturating_add(b.raw_len), idx + 1);
        }
        let mut tail_start = self.blocks.len();
        for idx in (head_end..self.blocks.len()).rev() {
            let Some(b) = self.blocks.get(idx) else { break };
            let cont = idx + 1 == self.blocks.len() || self.blocks.get(idx + 1).is_some_and(|n| b.contiguous_with(n));
            if tail_start < self.blocks.len() && (!cont || bytes.saturating_add(b.raw_len) > CAPTURE_BYTES) { break; }
            (bytes, tail_start) = (bytes.saturating_add(b.raw_len), idx);
        }
        let (mut out, mut jumps, mut retained, mut last_skip) = (String::new(), Vec::new(), 0usize, 0usize);
        for idx in (0..head_end).chain(tail_start..self.blocks.len()) {
            let Some(b) = self.blocks.get(idx) else { continue };
            let Ok(text) = self.decompress_block(idx, scratch) else { continue };
            let skip = b.first_source_line.saturating_sub(retained + 1);
            if skip > last_skip {
                jumps.push((retained + 1, skip));
                last_skip = skip;
            }
            out.push_str(text);
            retained = retained.saturating_add(b.line_count);
        }
        (out, jumps)
    }
}

fn protected_count<'a>(
    blocks: impl Iterator<Item = &'a CompressedBlock>, ram_limit: usize, raw_limit: usize,
) -> usize {
    let (mut count, mut ram, mut raw) = (0usize, 0usize, 0usize);
    for b in blocks {
        let (nr, nw) = (ram.saturating_add(b.ram_bytes()), raw.saturating_add(b.raw_len));
        if count > 0 && (nr > ram_limit || nw > raw_limit) { break; }
        (ram, raw, count) = (nr, nw, count + 1);
    }
    count
}

fn compose_excerpt_jumps(
    full_map: &LineMap, local_jumps: Vec<(usize, usize)>, excerpt_lines: usize,
) -> Option<Vec<(usize, usize)>> {
    let local_map = LineMap::new(local_jumps, excerpt_lines).ok()?;
    let (mut composed, mut last_skip) = (Vec::new(), 0usize);
    for row in 1..=excerpt_lines {
        let skip = full_map.source(local_map.source(row)).saturating_sub(row);
        if skip > last_skip {
            if composed.len() >= MAX_LINE_MAP_JUMPS { return None; }
            composed.push((row, skip));
            last_skip = skip;
        }
    }
    Some(composed)
}

fn skeleton_hash(line: &str) -> u64 {
    let (mut hash, mut in_digits, mut in_space) = (0xcbf2_9ce4_8422_2325u64, false, false);
    let trimmed = line.trim_end_matches(['\r', '\n']).trim();
    for byte in trimmed.bytes().take(512) {
        let norm = match byte {
            b'0'..=b'9' => { in_space = false; if in_digits { continue; } in_digits = true; b'#' }
            b if b.is_ascii_whitespace() => { in_digits = false; if in_space { continue; } in_space = true; b' ' }
            b => { (in_digits, in_space) = (false, false); b.to_ascii_lowercase() }
        };
        hash = (hash ^ u64::from(norm)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}
