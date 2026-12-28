//! Streaming literal, single-line regex, and gap-aware segment regex search over [`BlockLog`].

use broxy_vault::Zeroizing;
use regex_automata::meta::Regex;

use super::super::error::LogZoomError;
use super::super::store::pattern_error;
use super::blocks::{BLOCK_RAW_TARGET, BlockLog};

struct MaterializedSegment {
    buf: Zeroizing<String>,
    line_starts: Vec<usize>,
    span_start: usize,
    span_end: usize,
}

impl BlockLog {
    /// Searches compressed blocks with identical match semantics to plain `LogEntry::search`.
    pub(crate) fn search(
        &self,
        pattern: &str,
        first: usize,
        mut visit: impl FnMut(usize, usize) -> bool,
    ) -> Result<(), LogZoomError> {
        if is_plain_literal(pattern) {
            return self.search_literal(pattern, first, &mut visit);
        }
        let regex = Regex::new(pattern).map_err(|err| pattern_error(&err, pattern))?;
        if self.blocks.is_empty() {
            return Ok(());
        }
        if is_single_line_safe(pattern) && !regex.is_match("") {
            return self.search_single_line_regex(&regex, &mut visit);
        }
        self.search_segments_regex(&regex, &mut visit)
    }

    fn search_literal(
        &self,
        pattern: &str,
        first: usize,
        visit: &mut impl FnMut(usize, usize) -> bool,
    ) -> Result<(), LogZoomError> {
        let Some((start, within)) = self.locate_row(first) else {
            return Ok(());
        };
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        for idx in start..self.blocks.len() {
            let block = self.decompress_block(idx, &mut scratch)?;
            let skip = if idx == start { within } else { 0 };
            let offset = block
                .split_inclusive('\n')
                .take(skip)
                .map(str::len)
                .sum::<usize>();
            let text = block
                .get(offset..)
                .ok_or(LogZoomError::InvalidSliceFormat)?;
            let base = self
                .retained_prefix
                .get(idx)
                .ok_or(LogZoomError::InvalidSliceFormat)?
                + skip;
            let starts = text.match_indices(pattern).map(|(at, _)| at);
            if !emit_block_matches(text, base, starts, visit) {
                return Ok(());
            }
        }
        Ok(())
    }

    fn search_single_line_regex(
        &self,
        regex: &Regex,
        visit: &mut impl FnMut(usize, usize) -> bool,
    ) -> Result<(), LogZoomError> {
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        for idx in 0..self.blocks.len() {
            let text = self.decompress_block(idx, &mut scratch)?;
            let base = self.retained_prefix.get(idx).copied().unwrap_or(0);
            let starts = regex
                .find_iter(regex_automata::Input::new(text))
                .map(|m| m.start());
            if !emit_block_matches(text, base, starts, visit) {
                return Ok(());
            }
        }
        Ok(())
    }

    fn search_segments_regex(
        &self,
        regex: &Regex,
        visit: &mut impl FnMut(usize, usize) -> bool,
    ) -> Result<(), LogZoomError> {
        let ranges = self.contiguous_block_ranges();
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        let mut pending: Option<(usize, usize)> = None;
        for (seg_idx, (start_blk, end_blk)) in ranges.iter().copied().enumerate() {
            let (is_first, is_last) = (seg_idx == 0, seg_idx + 1 == ranges.len());
            let seg =
                self.materialize_segment(start_blk, end_blk, is_first, is_last, &mut scratch)?;
            let base = self.retained_prefix.get(start_blk).copied().unwrap_or(0);
            let input =
                regex_automata::Input::new(seg.buf.as_str()).span(seg.span_start..seg.span_end);
            for hit in regex.find_iter(input) {
                if hit.start() == seg.span_end && !is_last {
                    break;
                }
                let local_first = seg.line_starts.partition_point(|&s| s <= hit.start());
                if local_first == 0 {
                    continue;
                }
                let end_byte = hit.end().saturating_sub(1).max(hit.start());
                let local_last = seg.line_starts.partition_point(|&s| s <= end_byte);
                if !record_pending(&mut pending, base + local_first, base + local_last, visit) {
                    return Ok(());
                }
            }
        }
        if let Some((a, b)) = pending {
            visit(a, b);
        }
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
        if start < self.blocks.len() {
            ranges.push((start, self.blocks.len()));
        }
        ranges
    }

    fn materialize_segment(
        &self,
        start_blk: usize,
        end_blk: usize,
        is_first: bool,
        is_last: bool,
        scratch: &mut Vec<u8>,
    ) -> Result<MaterializedSegment, LogZoomError> {
        let seg_blocks = self.blocks.get(start_blk..end_blk).unwrap_or(&[]);
        let raw_cap: usize = seg_blocks.iter().map(|b| b.raw_len).sum();
        let mut buf = Zeroizing::new(String::with_capacity(raw_cap.saturating_add(5)));
        let span_start = if is_first {
            0
        } else {
            buf.push('\n');
            1
        };
        let mut line_starts = Vec::new();
        for idx in start_blk..end_blk {
            let text = self.decompress_block(idx, scratch)?;
            let (offset_base, mut rel) = (buf.len(), 0usize);
            for line in text.split_inclusive('\n') {
                line_starts.push(offset_base + rel);
                rel += line.len();
            }
            buf.push_str(text);
        }
        let span_end = buf.len();
        if !is_last {
            // Match the plain search's lookaround without allowing a match across the gap.
            let neighbor = self.decompress_block(end_blk, scratch)?;
            let first = neighbor
                .chars()
                .next()
                .ok_or(LogZoomError::InvalidSliceFormat)?;
            buf.push(first);
        }
        Ok(MaterializedSegment {
            buf,
            line_starts,
            span_start,
            span_end,
        })
    }
}

fn record_pending(
    pending: &mut Option<(usize, usize)>,
    first: usize,
    last: usize,
    visit: &mut impl FnMut(usize, usize) -> bool,
) -> bool {
    if let Some((p_first, p_last)) = pending
        && *p_first == first
    {
        *p_last = (*p_last).max(last);
        return true;
    }
    pending
        .replace((first, last))
        .is_none_or(|(a, b)| visit(a, b))
}

fn emit_block_matches(
    text: &str,
    base_row: usize,
    starts: impl Iterator<Item = usize>,
    visit: &mut impl FnMut(usize, usize) -> bool,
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
            if !visit(row, row) {
                return false;
            }
        }
    }
    true
}

fn is_plain_literal(pattern: &str) -> bool {
    !pattern.is_empty() && !pattern.bytes().any(|b| b"\n\r\\.+*?()|[]{}^$".contains(&b))
}

fn is_single_line_safe(pattern: &str) -> bool {
    // A range starting at a control character (even \t) can include LF.
    // Keep only escaped punctuation and positive digit/word classes on the fast path.
    const SAFE_ESCAPES: &[u8] = b"\\.+*?()|[]{}^$-/:=,;!@#%&_~'\"`<> dw";
    if pattern.is_empty()
        || pattern.bytes().any(|b| b.is_ascii_control())
        || pattern.contains(['^', '$'])
        || pattern.contains("[:")
        || pattern.contains("(?")
    {
        return false;
    }
    let mut escaped = false;
    for byte in pattern.bytes() {
        if escaped && !SAFE_ESCAPES.contains(&byte) {
            return false;
        }
        escaped = !escaped && byte == b'\\';
    }
    !escaped
}
