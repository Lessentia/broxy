//! Zero-trace compressed block-RAM storage and streaming query primitives for [`BlockLog`].

use broxy_vault::Zeroizing;
use regex_automata::meta::Regex;

use super::lz;
use super::super::error::LogZoomError;
use super::super::store::pattern_error;
use super::super::window::LineMap;

/// Target raw UTF-8 size per independently compressed block (`32 KiB`).
pub const BLOCK_RAW_TARGET: usize = 32 * 1024;
/// Maximum logical uncompressed UTF-8 retained in one [`BlockLog`] (`8 MiB`, zip-bomb bound).
pub const MAX_ARCHIVE_RAW_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) enum BlockPayload {
    Raw(Zeroizing<Vec<u8>>),
    Lz(Zeroizing<Vec<u8>>),
}

impl BlockPayload {
    pub(crate) fn len(&self) -> usize { match self { Self::Raw(b) | Self::Lz(b) => b.len() } }
    pub(crate) fn capacity(&self) -> usize { match self { Self::Raw(b) | Self::Lz(b) => b.capacity() } }
}

#[derive(Debug, Clone)]
pub(crate) struct CompressedBlock {
    pub(crate) first_source_line: usize,
    pub(crate) line_count: usize,
    pub(crate) raw_len: usize,
    pub(crate) payload: BlockPayload,
    pub(crate) has_error: bool,
    pub(crate) has_novelty: bool,
}

impl CompressedBlock {
    pub(crate) fn encode(
        first_source_line: usize, line_count: usize, text: String, has_error: bool, has_novelty: bool,
    ) -> Self {
        let raw_len = text.len();
        let payload = match lz::compress_block(text.as_bytes()) {
            Some(mut c) => { c.shrink_to_fit(); BlockPayload::Lz(Zeroizing::new(c)) }
            None => { let mut r = text.into_bytes(); r.shrink_to_fit(); BlockPayload::Raw(Zeroizing::new(r)) }
        };
        Self { first_source_line, line_count, raw_len, payload, has_error, has_novelty }
    }
    pub(crate) fn ram_bytes(&self) -> usize { self.payload.len().saturating_add(std::mem::size_of::<Self>()) }
    pub(crate) fn capacity_bytes(&self) -> usize { self.payload.capacity().saturating_add(std::mem::size_of::<Self>()) }
    pub(crate) fn contiguous_with(&self, next: &Self) -> bool {
        self.first_source_line.saturating_add(self.line_count) == next.first_source_line
    }
}

/// In-memory sequence of non-overlapping compressed UTF-8 blocks with O(log B) row lookup.
#[derive(Debug, Clone)]
pub struct BlockLog {
    pub(super) blocks: Vec<CompressedBlock>,
    retained_prefix: Vec<usize>,
    total_raw_bytes: usize,
    total_ram_bytes: usize,
    total_source_lines: usize,
    truncated: bool,
}

/// Single-block decompression cache for repeated row reads (P5: owns scratch buffer, no borrows).
#[derive(Default)]
pub(crate) struct BlockCursor {
    cached_idx: Option<usize>,
    buf: Zeroizing<Vec<u8>>,
    line_starts: Vec<usize>,
}

impl BlockCursor {
    pub(crate) fn row(&mut self, log: &BlockLog, row: usize) -> Option<&str> {
        let (idx, local) = log.locate_row(row)?;
        if self.cached_idx != Some(idx) {
            self.cached_idx = None;
            self.line_starts.clear();
            let text = log.decompress_block(idx, &mut self.buf).ok()?;
            index_starts_into(text, &mut self.line_starts);
            self.cached_idx = Some(idx);
        }
        let start = *self.line_starts.get(local)?;
        let end = self.line_starts.get(local + 1).copied().unwrap_or(self.buf.len());
        std::str::from_utf8(self.buf.get(start..end)?).ok()
    }
}

struct MaterializedSegment {
    buf: Zeroizing<String>,
    line_starts: Vec<usize>,
    span_start: usize,
    span_end: usize,
}

impl BlockLog {
    pub(super) fn from_blocks(blocks: Vec<CompressedBlock>, total_source_lines: usize, truncated: bool) -> Self {
        let mut retained_prefix = Vec::with_capacity(blocks.len() + 1);
        retained_prefix.push(0);
        let (mut retained, mut total_raw_bytes, mut total_ram_bytes) = (0usize, 0usize, 0usize);
        for b in &blocks {
            retained = retained.saturating_add(b.line_count);
            retained_prefix.push(retained);
            total_raw_bytes = total_raw_bytes.saturating_add(b.raw_len);
            total_ram_bytes = total_ram_bytes.saturating_add(b.ram_bytes());
        }
        Self { blocks, retained_prefix, total_raw_bytes, total_ram_bytes, total_source_lines, truncated }
    }

    #[must_use] pub const fn ram_bytes(&self) -> usize { self.total_ram_bytes }
    #[must_use] pub fn capacity_bytes(&self) -> usize { self.blocks.iter().map(CompressedBlock::capacity_bytes).sum() }
    #[must_use] pub const fn raw_bytes(&self) -> usize { self.total_raw_bytes }
    #[must_use] pub fn line_count(&self) -> usize { self.retained_prefix.last().copied().unwrap_or(0) }
    #[must_use] pub const fn total_source_lines(&self) -> usize { self.total_source_lines }
    #[must_use] pub const fn is_truncated(&self) -> bool { self.truncated }
    #[must_use] pub fn block_count(&self) -> usize { self.blocks.len() }

    #[must_use]
    pub fn jumps(&self) -> Vec<(usize, usize)> {
        let (mut jumps, mut last_skip) = (Vec::new(), 0usize);
        for (idx, b) in self.blocks.iter().enumerate() {
            let first_retained = self.retained_prefix.get(idx).copied().unwrap_or(0) + 1;
            let skip = b.first_source_line.saturating_sub(first_retained);
            if skip > last_skip {
                jumps.push((first_retained, skip));
                last_skip = skip;
            }
        }
        jumps
    }

    #[must_use]
    pub fn line_map(&self) -> LineMap {
        match LineMap::new(self.jumps(), self.line_count()) {
            Ok(map) => map,
            Err(_) => LineMap::default(),
        }
    }

    pub(crate) fn locate_row(&self, row: usize) -> Option<(usize, usize)> {
        if row == 0 { return None; }
        let idx = self.retained_prefix.partition_point(|&count| count < row).checked_sub(1)?;
        if idx >= self.blocks.len() { return None; }
        Some((idx, row.checked_sub(*self.retained_prefix.get(idx)? + 1)?))
    }

    pub(crate) fn decompress_block<'a>(&self, idx: usize, buf: &'a mut Vec<u8>) -> Result<&'a str, LogZoomError> {
        let block = self.blocks.get(idx).ok_or(LogZoomError::InvalidSliceFormat)?;
        match &block.payload {
            BlockPayload::Raw(raw) => { buf.clear(); buf.extend_from_slice(raw.as_slice()); }
            BlockPayload::Lz(c) => {
                lz::decompress_block_into(c.as_slice(), block.raw_len, buf)
                    .map_err(|_| LogZoomError::InvalidSliceFormat)?;
            }
        }
        std::str::from_utf8(buf.as_slice()).map_err(|_| LogZoomError::InvalidSliceFormat)
    }

    pub(crate) fn for_each_row_in_range(
        &self, first: usize, last: usize, mut visit: impl FnMut(usize, &str) -> bool,
    ) {
        let capped_last = last.min(self.line_count());
        if first == 0 || first > capped_last { return; }
        let Some((mut block_idx, mut skip)) = self.locate_row(first) else { return; };
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        let mut row = first;
        while row <= capped_last && block_idx < self.blocks.len() {
            let Ok(text) = self.decompress_block(block_idx, &mut scratch) else { return; };
            for line in text.split_inclusive('\n').skip(skip) {
                if !visit(row, line) { return; }
                row += 1;
                if row > capped_last { return; }
            }
            (skip, block_idx) = (0, block_idx + 1);
        }
    }

    /// Searches compressed blocks with identical match semantics to plain `LogEntry::search`.
    pub(crate) fn search(&self, pattern: &str, mut visit: impl FnMut(usize, usize) -> bool) -> Result<(), LogZoomError> {
        if is_plain_literal(pattern) {
            return self.search_literal(pattern, &mut visit);
        }
        let regex = Regex::new(pattern).map_err(|err| pattern_error(&err, pattern))?;
        if self.blocks.is_empty() { return Ok(()); }
        if is_single_line_safe(pattern) && !regex.is_match("") {
            return self.search_single_line_regex(&regex, &mut visit);
        }
        self.search_segments_regex(&regex, &mut visit)
    }

    fn search_literal(&self, pattern: &str, visit: &mut impl FnMut(usize, usize) -> bool) -> Result<(), LogZoomError> {
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        for idx in 0..self.blocks.len() {
            let text = self.decompress_block(idx, &mut scratch)?;
            if !text.contains(pattern) { continue; }
            let base = self.retained_prefix.get(idx).copied().unwrap_or(0);
            let starts = text.match_indices(pattern).map(|(at, _)| at);
            if !emit_block_matches(text, base, starts, visit) { return Ok(()); }
        }
        Ok(())
    }

    fn search_single_line_regex(&self, regex: &Regex, visit: &mut impl FnMut(usize, usize) -> bool) -> Result<(), LogZoomError> {
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        for idx in 0..self.blocks.len() {
            let text = self.decompress_block(idx, &mut scratch)?;
            let base = self.retained_prefix.get(idx).copied().unwrap_or(0);
            let starts = regex.find_iter(regex_automata::Input::new(text)).map(|m| m.start());
            if !emit_block_matches(text, base, starts, visit) { return Ok(()); }
        }
        Ok(())
    }

    fn search_segments_regex(&self, regex: &Regex, visit: &mut impl FnMut(usize, usize) -> bool) -> Result<(), LogZoomError> {
        let ranges = self.contiguous_block_ranges();
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        let mut pending: Option<(usize, usize)> = None;
        for (seg_idx, (start_blk, end_blk)) in ranges.iter().copied().enumerate() {
            let (is_first, is_last) = (seg_idx == 0, seg_idx + 1 == ranges.len());
            let seg = self.materialize_segment(start_blk, end_blk, is_first, is_last, &mut scratch)?;
            let base = self.retained_prefix.get(start_blk).copied().unwrap_or(0);
            let input = regex_automata::Input::new(seg.buf.as_str()).span(seg.span_start..seg.span_end);
            for hit in regex.find_iter(input) {
                if hit.start() == seg.span_end && !is_last { break; }
                let local_first = seg.line_starts.partition_point(|&s| s <= hit.start());
                if local_first == 0 { continue; }
                let local_last = seg.line_starts.partition_point(|&s| s <= hit.end().saturating_sub(1).max(hit.start()));
                if !record_pending(&mut pending, base + local_first, base + local_last, visit) { return Ok(()); }
            }
        }
        if let Some((a, b)) = pending { visit(a, b); }
        Ok(())
    }

    fn contiguous_block_ranges(&self) -> Vec<(usize, usize)> {
        let (mut ranges, mut start) = (Vec::new(), 0usize);
        for idx in 1..self.blocks.len() {
            let pair = self.blocks.get(idx - 1).zip(self.blocks.get(idx));
            if !pair.is_some_and(|(p, c)| p.contiguous_with(c)) {
                ranges.push((start, idx));
                start = idx;
            }
        }
        if start < self.blocks.len() { ranges.push((start, self.blocks.len())); }
        ranges
    }

    fn materialize_segment(
        &self, start_blk: usize, end_blk: usize, is_first: bool, is_last: bool, scratch: &mut Vec<u8>,
    ) -> Result<MaterializedSegment, LogZoomError> {
        let seg_blocks = self.blocks.get(start_blk..end_blk).unwrap_or(&[]);
        let raw_cap: usize = seg_blocks.iter().map(|b| b.raw_len).sum();
        let mut buf = Zeroizing::new(String::with_capacity(raw_cap.saturating_add(2)));
        let span_start = if is_first { 0 } else { buf.push('\n'); 1 };
        let mut line_starts = Vec::new();
        for idx in start_blk..end_blk {
            let text = self.decompress_block(idx, scratch)?;
            let (offset_base, mut rel) = (buf.len(), 0usize);
            for line in text.split_inclusive('\n') { line_starts.push(offset_base + rel); rel += line.len(); }
            buf.push_str(text);
        }
        let span_end = buf.len();
        if !is_last { buf.push(' '); }
        Ok(MaterializedSegment { buf, line_starts, span_start, span_end })
    }
}

fn record_pending(
    pending: &mut Option<(usize, usize)>, first: usize, last: usize, visit: &mut impl FnMut(usize, usize) -> bool,
) -> bool {
    if let Some((p_first, p_last)) = pending && *p_first == first {
        *p_last = (*p_last).max(last);
        return true;
    }
    pending.replace((first, last)).is_none_or(|(a, b)| visit(a, b))
}

fn emit_block_matches(
    text: &str, base_row: usize, starts: impl Iterator<Item = usize>, visit: &mut impl FnMut(usize, usize) -> bool,
) -> bool {
    let (mut last_pos, mut line_offset, mut last_emitted) = (0usize, 1usize, 0usize);
    for at in starts {
        if let Some(span) = text.get(last_pos..at) {
            line_offset += span.bytes().filter(|&b| b == b'\n').count();
        }
        last_pos = at;
        let row = base_row + line_offset;
        if row != last_emitted {
            last_emitted = row;
            if !visit(row, row) { return false; }
        }
    }
    true
}

fn index_starts_into(text: &str, out: &mut Vec<usize>) {
    let mut offset = 0usize;
    for row in text.split_inclusive('\n') { out.push(offset); offset += row.len(); }
}

fn is_plain_literal(pattern: &str) -> bool {
    !pattern.is_empty() && !pattern.bytes().any(|b| b"\n\r\\.+*?()|[]{}^$".contains(&b))
}

fn is_single_line_safe(pattern: &str) -> bool {
    const SAFE_ESCAPES: &[u8] = b"\\.+*?()|[]{}^$-/:=,;!@#%&_~'\"`<> dwSt";
    if pattern.is_empty() || pattern.contains(['\n', '\r', '^', '$']) || pattern.contains("[^") || pattern.contains("(?") {
        return false;
    }
    let mut escaped = false;
    for byte in pattern.bytes() {
        if escaped && !SAFE_ESCAPES.contains(&byte) { return false; }
        escaped = !escaped && byte == b'\\';
    }
    !escaped
}
