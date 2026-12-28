//! Validated [`BlockLog`] construction, bounded excerpt extraction, coordinate jump composition,
//! and structural novelty hashing.

use broxy_vault::Zeroizing;

use super::super::error::LogZoomError;
use super::super::window::{CAPTURE_BYTES, LineMap, Window};
use super::blocks::{BLOCK_RAW_TARGET, BlockLog, CompressedBlock};

const MAX_LINE_MAP_JUMPS: usize = 513;
type Jumps = Vec<(usize, usize)>;

pub(super) struct ValidatedBlocks {
    pub(super) retained_prefix: Vec<usize>,
    pub(super) line_map: LineMap,
    pub(super) total_raw_bytes: usize,
    pub(super) total_ram_bytes: usize,
    pub(super) max_source_line: usize,
}

impl BlockLog {
    /// Validates block coordinates and gap bounds (`<= 513`), constructing a [`BlockLog`] or `Err`.
    pub(super) fn from_blocks(
        blocks: Vec<CompressedBlock>,
        total_source_lines: usize,
        truncated: bool,
    ) -> Result<Self, &'static str> {
        let validated = validate_blocks(&blocks)?;
        Ok(Self::from_validated(
            blocks,
            validated,
            total_source_lines,
            truncated,
        ))
    }

    /// Fail-closed assembly for [`super::CaptureArchive::finish`]: never substitutes an empty
    /// coordinate map on an incomplete archive. Falls back to `[head, tail]` (with `truncated=true`),
    /// or an empty `truncated=true` archive if even two-block coordinates overflow.
    pub(super) fn from_blocks_fail_closed(
        blocks: Vec<CompressedBlock>,
        total_source_lines: usize,
        truncated: bool,
    ) -> Self {
        if let Ok(validated) = validate_blocks(&blocks) {
            return Self::from_validated(blocks, validated, total_source_lines, truncated);
        }
        let reduced = fallback_head_tail_blocks(blocks);
        if let Ok(log) = Self::from_blocks(reduced, total_source_lines, true) {
            return log;
        }
        Self::empty(total_source_lines, true)
    }

    /// Validates and builds a compressed [`BlockLog`] from `(first_source_line, text)` segments.
    /// Every segment except the last must end in `\n` to keep excerpt rows distinct.
    /// Rejects zero/empty/overlapping/non-monotonic coordinates and `> 513` transcript gaps.
    pub fn try_build_from_segments(
        segments: Vec<(usize, String)>,
        total_source_lines: usize,
        truncated: bool,
    ) -> Result<Self, &'static str> {
        let segment_count = segments.len();
        let mut blocks = Vec::with_capacity(segment_count);
        for (idx, (first_source_line, text)) in segments.into_iter().enumerate() {
            let line_count = text.lines().count();
            if line_count == 0 {
                return Err("invalid transcript coordinates");
            }
            if idx + 1 < segment_count && !text.ends_with('\n') {
                return Err("unterminated non-final segment");
            }
            blocks.push(CompressedBlock::encode(
                first_source_line,
                line_count,
                text,
                false,
                false,
            ));
        }
        Self::from_blocks(blocks, total_source_lines, truncated)
    }

    /// Builds a `<= CAPTURE_BYTES` display excerpt and exact source-coordinate jump table.
    /// Returns an error if the block data or excerpt coordinates cannot be decoded.
    pub fn build_bounded_excerpt(&self) -> Result<(String, Jumps), LogZoomError> {
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        if self.raw_bytes() <= CAPTURE_BYTES {
            let mut out = String::with_capacity(self.raw_bytes());
            for idx in 0..self.blocks.len() {
                out.push_str(self.decompress_block(idx, &mut scratch)?);
            }
            return Ok((out, self.jumps()));
        }
        let mut window = Window::default();
        for idx in 0..self.blocks.len() {
            window.push(self.decompress_block(idx, &mut scratch)?);
        }
        let (excerpt, local_jumps) = window.finish();
        let full_map = self.line_map();
        if !full_map.has_gaps() {
            return Ok((excerpt, local_jumps));
        }
        match compose_excerpt_jumps(full_map, local_jumps, excerpt.lines().count())? {
            Some(jumps) => Ok((excerpt, jumps)),
            None => self.build_head_tail_excerpt(&mut scratch),
        }
    }

    fn build_head_tail_excerpt(
        &self,
        scratch: &mut Vec<u8>,
    ) -> Result<(String, Jumps), LogZoomError> {
        let (mut head_end, mut bytes) = (0usize, 0usize);
        for (idx, b) in self.blocks.iter().enumerate() {
            let cont = idx == 0
                || self
                    .blocks
                    .get(idx - 1)
                    .is_some_and(|p| p.contiguous_with(b));
            if idx > 0 && (!cont || bytes.saturating_add(b.raw_len) > CAPTURE_BYTES / 2) {
                break;
            }
            (bytes, head_end) = (bytes.saturating_add(b.raw_len), idx + 1);
        }
        let mut tail_start = self.blocks.len();
        for idx in (head_end..self.blocks.len()).rev() {
            let b = self
                .blocks
                .get(idx)
                .ok_or(LogZoomError::InvalidSliceFormat)?;
            let cont = idx + 1 == self.blocks.len()
                || self
                    .blocks
                    .get(idx + 1)
                    .is_some_and(|n| b.contiguous_with(n));
            if tail_start < self.blocks.len()
                && (!cont || bytes.saturating_add(b.raw_len) > CAPTURE_BYTES)
            {
                break;
            }
            (bytes, tail_start) = (bytes.saturating_add(b.raw_len), idx);
        }
        // Explicit segments may be wider than blocks produced by streaming capture.
        if bytes > CAPTURE_BYTES {
            return Err(LogZoomError::InvalidSliceFormat);
        }
        let (mut out, mut jumps, mut retained, mut last_skip) =
            (String::new(), Vec::new(), 0usize, 0usize);
        for idx in (0..head_end).chain(tail_start..self.blocks.len()) {
            let b = self
                .blocks
                .get(idx)
                .ok_or(LogZoomError::InvalidSliceFormat)?;
            let text = self.decompress_block(idx, scratch)?;
            let skip = b.first_source_line.saturating_sub(retained + 1);
            if skip > last_skip {
                jumps.push((retained + 1, skip));
                last_skip = skip;
            }
            out.push_str(text);
            retained = retained.saturating_add(b.line_count);
        }
        Ok((out, jumps))
    }
}

fn validate_blocks(blocks: &[CompressedBlock]) -> Result<ValidatedBlocks, &'static str> {
    let mut retained_prefix = Vec::with_capacity(blocks.len() + 1);
    retained_prefix.push(0);
    let mut jumps = Vec::new();
    let (mut retained, mut total_raw_bytes, mut total_ram_bytes) = (0usize, 0usize, 0usize);
    let (mut prev_end, mut last_skip) = (0usize, 0usize);
    for b in blocks {
        if b.first_source_line == 0 || b.line_count == 0 || b.first_source_line <= prev_end {
            return Err("invalid transcript coordinates");
        }
        let end_line = b
            .first_source_line
            .checked_add(b.line_count)
            .and_then(|n| n.checked_sub(1))
            .ok_or("invalid transcript coordinates")?;
        let first_retained = retained
            .checked_add(1)
            .ok_or("invalid transcript coordinates")?;
        let skip = b
            .first_source_line
            .checked_sub(first_retained)
            .ok_or("invalid transcript coordinates")?;
        if skip < last_skip {
            return Err("invalid transcript coordinates");
        }
        if skip > last_skip {
            jumps.push((first_retained, skip));
            last_skip = skip;
        }
        prev_end = end_line;
        retained = retained
            .checked_add(b.line_count)
            .ok_or("invalid transcript coordinates")?;
        retained_prefix.push(retained);
        total_raw_bytes = total_raw_bytes.saturating_add(b.raw_len);
        total_ram_bytes = total_ram_bytes.saturating_add(b.ram_bytes());
    }
    let line_map = LineMap::new(jumps, retained)?;
    Ok(ValidatedBlocks {
        retained_prefix,
        line_map,
        total_raw_bytes,
        total_ram_bytes,
        max_source_line: prev_end,
    })
}

fn fallback_head_tail_blocks(mut blocks: Vec<CompressedBlock>) -> Vec<CompressedBlock> {
    if blocks.len() <= 2 {
        return blocks;
    }
    let tail = blocks.pop();
    blocks.truncate(1);
    if let Some(last) = tail {
        blocks.push(last);
    }
    blocks
}

pub(super) fn protected_count<'a>(
    blocks: impl Iterator<Item = &'a CompressedBlock>,
    ram_limit: usize,
    raw_limit: usize,
) -> usize {
    let (mut count, mut ram, mut raw) = (0usize, 0usize, 0usize);
    for b in blocks {
        let (nr, nw) = (
            ram.saturating_add(b.ram_bytes()),
            raw.saturating_add(b.raw_len),
        );
        if count > 0 && (nr > ram_limit || nw > raw_limit) {
            break;
        }
        (ram, raw, count) = (nr, nw, count + 1);
    }
    count
}

fn compose_excerpt_jumps(
    full_map: &LineMap,
    local_jumps: Jumps,
    excerpt_lines: usize,
) -> Result<Option<Jumps>, LogZoomError> {
    let local_map =
        LineMap::new(local_jumps, excerpt_lines).map_err(|_| LogZoomError::InvalidSliceFormat)?;
    let (mut composed, mut last_skip) = (Vec::new(), 0usize);
    for row in 1..=excerpt_lines {
        let skip = full_map.source(local_map.source(row)).saturating_sub(row);
        if skip > last_skip {
            if composed.len() >= MAX_LINE_MAP_JUMPS {
                // Both maps are valid, but their union requires a smaller excerpt.
                return Ok(None);
            }
            composed.push((row, skip));
            last_skip = skip;
        }
    }
    Ok(Some(composed))
}

#[cfg(test)]
#[test]
fn invalid_excerpt_coordinates_are_not_a_request_for_a_smaller_excerpt() {
    assert_eq!(
        compose_excerpt_jumps(&LineMap::default(), vec![(2, 1)], 1),
        Err(LogZoomError::InvalidSliceFormat)
    );
}

pub(super) fn skeleton_hash(line: &str) -> u64 {
    let (mut hash, mut in_digits, mut in_space) = (0xcbf2_9ce4_8422_2325u64, false, false);
    let trimmed = line.trim_end_matches(['\r', '\n']).trim();
    for byte in trimmed.bytes().take(512) {
        let norm = match byte {
            b'0'..=b'9' => {
                in_space = false;
                if in_digits {
                    continue;
                }
                in_digits = true;
                b'#'
            }
            b if b.is_ascii_whitespace() => {
                in_digits = false;
                if in_space {
                    continue;
                }
                in_space = true;
                b' '
            }
            b => {
                (in_digits, in_space) = (false, false);
                b.to_ascii_lowercase()
            }
        };
        hash = (hash ^ u64::from(norm)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

#[test]
fn review_fallback_checks_both_mandatory_blocks() -> Result<(), &'static str> {
    for (a, b) in [
        (CAPTURE_BYTES, 1),
        (1, CAPTURE_BYTES),
        (CAPTURE_BYTES + 1, 1),
    ] {
        let log = BlockLog::try_build_from_segments(
            vec![(1, format!("{}\n", "a".repeat(a - 1))), (3, "b".repeat(b))],
            3,
            true,
        )?;
        let mut scratch = Zeroizing::new(Vec::new());
        assert_eq!(
            log.build_head_tail_excerpt(&mut scratch),
            Err(LogZoomError::InvalidSliceFormat)
        );
    }
    Ok(())
}
