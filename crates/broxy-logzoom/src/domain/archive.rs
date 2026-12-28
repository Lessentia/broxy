//! Lossless compressed block-RAM streaming capture (`CaptureArchive`) with bounded budgets,
//! format-independent novelty/error retention, and exact `LineMap` gap preservation.

use std::borrow::Cow;
use std::collections::HashSet;

pub mod blocks;
mod excerpt;
pub mod lz;
mod search;
pub use blocks::{BLOCK_RAW_TARGET, BlockLog, MAX_ARCHIVE_RAW_BYTES};

use super::ansi::Ansi;
use super::diagnostics::is_error_line;
use super::window::{CAPTURE_BYTES, LINE_CLIPPED_MARKER};
use blocks::CompressedBlock;
use excerpt::{protected_count, skeleton_hash};

const MAX_LINE_BYTES: usize = 16 * 1024;
const MIN_BLOCK_TARGET: usize = 1024;
const MAX_NOVEL_SKELETONS: usize = 2048;
const MAX_ARCHIVE_GAPS: usize = 512;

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
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureArchive {
    /// Creates a streaming archive bounded to `CAPTURE_BYTES` (`512 KiB`) RAM and `8 MiB` raw.
    #[must_use]
    pub fn new() -> Self {
        Self::with_caps(CAPTURE_BYTES, MAX_ARCHIVE_RAW_BYTES)
    }

    /// Creates a streaming archive with explicit RAM and uncompressed raw byte limits.
    #[must_use]
    pub fn with_caps(ram_cap: usize, raw_cap: usize) -> Self {
        let block_target = BLOCK_RAW_TARGET.min((ram_cap / 4).max(MIN_BLOCK_TARGET));
        Self {
            ram_cap,
            raw_cap,
            block_target,
            ansi: Ansi::default(),
            blocks: Vec::new(),
            ram_bytes: 0,
            raw_bytes: 0,
            active: ActiveBlock::default(),
            pending: String::new(),
            total_rows: 0,
            novel_skeletons: HashSet::new(),
            evicted: false,
            clipped_any: false,
        }
    }

    /// Feeds one redacted UTF-8 chunk into the compressed block stream.
    pub fn push(&mut self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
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
        if !self.pending.is_empty() {
            self.commit_pending_line();
        }
        self.flush_active_block();
        self.enforce_budgets();
        let initial_truncated = self.evicted || self.clipped_any;
        let block_log =
            BlockLog::from_blocks_fail_closed(self.blocks, self.total_rows, initial_truncated);
        let Ok((excerpt, excerpt_jumps)) = block_log.build_bounded_excerpt() else {
            // Never publish a prefix with coordinates from an unreadable archive.
            return CapturedArchive {
                block_log: BlockLog::empty(self.total_rows, true),
                excerpt: String::new(),
                excerpt_jumps: Vec::new(),
                truncated: true,
            };
        };
        let truncated = block_log.is_truncated();
        CapturedArchive {
            block_log,
            excerpt,
            excerpt_jumps,
            truncated,
        }
    }

    fn push_line_part(&mut self, part: &str) {
        let pending = self.pending.len();
        if pending <= MAX_LINE_BYTES {
            let avail = MAX_LINE_BYTES - pending;
            let end = part.floor_char_boundary(avail.min(part.len()));
            if let Some(head) = part.get(..end) {
                self.pending.push_str(head);
            }
            if end < part.len() {
                self.pending.push_str(LINE_CLIPPED_MARKER);
                self.clipped_any = true;
            }
        }
        if part.ends_with('\n') {
            if !self.pending.ends_with('\n') {
                self.pending.push('\n');
            }
            self.commit_pending_line();
        }
    }

    fn commit_pending_line(&mut self) {
        self.total_rows = self.total_rows.saturating_add(1);
        let line = std::mem::take(&mut self.pending);
        if self.active.lines == 0 {
            self.active.first_line = self.total_rows;
        }
        if !self.active.has_error && is_error_line(&line) {
            self.active.has_error = true;
        }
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
        if self.active.lines == 0 {
            return;
        }
        let active = std::mem::take(&mut self.active);
        let block = CompressedBlock::encode(
            active.first_line,
            active.lines,
            active.text,
            active.has_error,
            active.has_novelty,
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
        while self.exceeds_budget() && !self.blocks.is_empty() {
            self.remove_block(0);
        }
        while self.count_gaps() > MAX_ARCHIVE_GAPS && self.blocks.len() > 2 {
            let victim = self
                .find_gap_adjacent(1, self.blocks.len() - 1)
                .unwrap_or(1);
            self.remove_block(victim);
        }
    }

    fn exceeds_budget(&self) -> bool {
        self.ram_bytes.saturating_add(self.active.text.len()) > self.ram_cap
            || self.raw_bytes.saturating_add(self.active.text.len()) > self.raw_cap
    }

    fn remove_block(&mut self, idx: usize) {
        if idx >= self.blocks.len() {
            return;
        }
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
        if head < tail {
            (head, tail)
        } else {
            (1, len.saturating_sub(1))
        }
    }

    fn find_gap_adjacent(&self, start: usize, end: usize) -> Option<usize> {
        let (mut non_err, mut any) = (None, None);
        for idx in start..end {
            let Some(block) = self.blocks.get(idx) else {
                continue;
            };
            if !self.is_adjacent_to_gap(idx) {
                continue;
            }
            if !block.has_error && !block.has_novelty {
                return Some(idx);
            }
            if !block.has_error {
                non_err.get_or_insert(idx);
            }
            any.get_or_insert(idx);
        }
        non_err.or(any)
    }

    fn count_gaps(&self) -> usize {
        let head = usize::from(self.blocks.first().is_some_and(|b| b.first_source_line > 1));
        let inner = self
            .blocks
            .windows(2)
            .filter(|w| matches!(w, [p, c] if !p.contiguous_with(c)))
            .count();
        head + inner
    }

    fn is_adjacent_to_gap(&self, idx: usize) -> bool {
        let Some(curr) = self.blocks.get(idx) else {
            return false;
        };
        let before = idx
            .checked_sub(1)
            .and_then(|i| self.blocks.get(i))
            .map_or(curr.first_source_line > 1, |prev| {
                !prev.contiguous_with(curr)
            });
        let after = self
            .blocks
            .get(idx + 1)
            .is_some_and(|next| !curr.contiguous_with(next));
        before || after
    }
}

#[cfg(test)]
#[test]
fn corrupt_second_block_never_yields_a_successful_prefix() -> Result<(), &'static str> {
    use super::error::LogZoomError::InvalidSliceFormat;
    use blocks::{BlockCursor, BlockPayload};

    let mut archive = CaptureArchive::new();
    for row in ["head\n", "tail\n"] {
        archive.push(row);
        archive.flush_active_block();
    }
    let tail = archive.blocks.last_mut().ok_or("missing tail")?;
    tail.payload = BlockPayload::Lz(broxy_vault::Zeroizing::new(Vec::new()));
    let log = BlockLog::from_blocks(archive.blocks.clone(), 2, false)?;
    let mut cursor = BlockCursor::default();
    assert_eq!(cursor.row(&log, 1), Ok("head\n"));
    assert_eq!(cursor.row(&log, 2), Err(InvalidSliceFormat));
    assert_eq!(
        log.for_each_row_in_range(1, 2, |_, _| true),
        Err(InvalidSliceFormat)
    );
    assert_eq!(log.build_bounded_excerpt(), Err(InvalidSliceFormat));
    let capture = archive.finish();
    assert!(capture.truncated && capture.block_log.is_truncated());
    assert_eq!(capture.block_log.total_source_lines(), 2);
    assert!(capture.excerpt.is_empty());
    Ok(())
}
