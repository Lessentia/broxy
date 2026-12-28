//! Zero-trace compressed block-RAM storage and O(log B) row lookup for [`BlockLog`].

use broxy_vault::Zeroizing;

use super::super::error::LogZoomError;
use super::super::window::LineMap;
use super::excerpt::ValidatedBlocks;
use super::lz;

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
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Raw(b) | Self::Lz(b) => b.len(),
        }
    }

    pub(crate) fn capacity(&self) -> usize {
        match self {
            Self::Raw(b) | Self::Lz(b) => b.capacity(),
        }
    }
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
        first_source_line: usize,
        line_count: usize,
        text: String,
        has_error: bool,
        has_novelty: bool,
    ) -> Self {
        let raw_len = text.len();
        let payload = match lz::compress_block(text.as_bytes()) {
            Some(mut c) => {
                c.shrink_to_fit();
                BlockPayload::Lz(Zeroizing::new(c))
            }
            None => {
                let mut r = text.into_bytes();
                r.shrink_to_fit();
                BlockPayload::Raw(Zeroizing::new(r))
            }
        };
        Self {
            first_source_line,
            line_count,
            raw_len,
            payload,
            has_error,
            has_novelty,
        }
    }

    pub(crate) fn ram_bytes(&self) -> usize {
        self.payload
            .len()
            .saturating_add(std::mem::size_of::<Self>())
    }

    pub(crate) fn capacity_bytes(&self) -> usize {
        self.payload
            .capacity()
            .saturating_add(std::mem::size_of::<Self>())
    }

    pub(crate) fn contiguous_with(&self, next: &Self) -> bool {
        self.first_source_line.saturating_add(self.line_count) == next.first_source_line
    }
}

/// In-memory sequence of non-overlapping compressed UTF-8 blocks with a validated [`LineMap`].
#[derive(Debug, Clone)]
pub struct BlockLog {
    pub(super) blocks: Vec<CompressedBlock>,
    pub(super) retained_prefix: Vec<usize>,
    line_map: LineMap,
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
    pub(crate) fn row(&mut self, log: &BlockLog, row: usize) -> Result<&str, LogZoomError> {
        let (idx, local) = log
            .locate_row(row)
            .ok_or(LogZoomError::InvalidSliceFormat)?;
        if self.cached_idx != Some(idx) {
            self.cached_idx = None;
            self.line_starts.clear();
            let text = log.decompress_block(idx, &mut self.buf)?;
            index_starts_into(text, &mut self.line_starts);
            self.cached_idx = Some(idx);
        }
        let start = *self
            .line_starts
            .get(local)
            .ok_or(LogZoomError::InvalidSliceFormat)?;
        let end = self
            .line_starts
            .get(local + 1)
            .copied()
            .unwrap_or(self.buf.len());
        let bytes = self
            .buf
            .get(start..end)
            .ok_or(LogZoomError::InvalidSliceFormat)?;
        std::str::from_utf8(bytes).map_err(|_| LogZoomError::InvalidSliceFormat)
    }
}

impl BlockLog {
    pub(super) fn from_validated(
        blocks: Vec<CompressedBlock>,
        validated: ValidatedBlocks,
        total_source_lines: usize,
        truncated: bool,
    ) -> Self {
        // A caller can report additional loss, but cannot erase gaps in the coordinates.
        let truncated = truncated
            || validated.line_map.has_gaps()
            || total_source_lines > validated.max_source_line;
        Self {
            blocks,
            retained_prefix: validated.retained_prefix,
            line_map: validated.line_map,
            total_raw_bytes: validated.total_raw_bytes,
            total_ram_bytes: validated.total_ram_bytes,
            total_source_lines: total_source_lines.max(validated.max_source_line),
            truncated,
        }
    }

    pub(super) fn empty(total_source_lines: usize, truncated: bool) -> Self {
        Self {
            blocks: Vec::new(),
            retained_prefix: vec![0],
            line_map: LineMap::default(),
            total_raw_bytes: 0,
            total_ram_bytes: 0,
            total_source_lines,
            truncated,
        }
    }

    #[must_use]
    pub const fn ram_bytes(&self) -> usize {
        self.total_ram_bytes
    }

    #[must_use]
    pub fn capacity_bytes(&self) -> usize {
        self.blocks
            .iter()
            .map(CompressedBlock::capacity_bytes)
            .sum()
    }

    #[must_use]
    pub const fn raw_bytes(&self) -> usize {
        self.total_raw_bytes
    }

    #[must_use]
    pub fn line_count(&self) -> usize {
        self.retained_prefix.last().copied().unwrap_or(0)
    }

    #[must_use]
    pub const fn total_source_lines(&self) -> usize {
        self.total_source_lines
    }

    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    #[must_use]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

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

    /// Returns the coordinate map validated at construction time.
    #[must_use]
    pub const fn line_map(&self) -> &LineMap {
        &self.line_map
    }

    pub(crate) fn locate_row(&self, row: usize) -> Option<(usize, usize)> {
        if row == 0 {
            return None;
        }
        let idx = self
            .retained_prefix
            .partition_point(|&count| count < row)
            .checked_sub(1)?;
        if idx >= self.blocks.len() {
            return None;
        }
        Some((idx, row.checked_sub(*self.retained_prefix.get(idx)? + 1)?))
    }

    pub(crate) fn decompress_block<'a>(
        &self,
        idx: usize,
        buf: &'a mut Vec<u8>,
    ) -> Result<&'a str, LogZoomError> {
        let block = self
            .blocks
            .get(idx)
            .ok_or(LogZoomError::InvalidSliceFormat)?;
        match &block.payload {
            BlockPayload::Raw(raw) => {
                buf.clear();
                buf.extend_from_slice(raw.as_slice());
            }
            BlockPayload::Lz(c) => {
                lz::decompress_block_into(c.as_slice(), block.raw_len, buf)
                    .map_err(|_| LogZoomError::InvalidSliceFormat)?;
            }
        }
        if buf.len() != block.raw_len || (idx + 1 < self.blocks.len() && !buf.ends_with(b"\n")) {
            return Err(LogZoomError::InvalidSliceFormat);
        }
        std::str::from_utf8(buf.as_slice()).map_err(|_| LogZoomError::InvalidSliceFormat)
    }

    pub(crate) fn for_each_row_in_range(
        &self,
        first: usize,
        last: usize,
        mut visit: impl FnMut(usize, &str) -> bool,
    ) -> Result<(), LogZoomError> {
        let capped_last = last.min(self.line_count());
        if first > capped_last {
            return Ok(());
        }
        let (mut block_idx, mut skip) = self
            .locate_row(first)
            .ok_or(LogZoomError::InvalidSliceFormat)?;
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        let mut row = first;
        while row <= capped_last && block_idx < self.blocks.len() {
            let text = self.decompress_block(block_idx, &mut scratch)?;
            for line in text.split_inclusive('\n').skip(skip) {
                if !visit(row, line) || row == capped_last {
                    return Ok(());
                }
                row += 1;
            }
            (skip, block_idx) = (0, block_idx + 1);
        }
        Err(LogZoomError::InvalidSliceFormat)
    }
}

fn index_starts_into(text: &str, out: &mut Vec<usize>) {
    let mut offset = 0usize;
    for row in text.split_inclusive('\n') {
        out.push(offset);
        offset += row.len();
    }
}

#[cfg(test)]
#[test]
fn excerpt_rejects_a_missing_block_boundary_after_decoding() -> Result<(), &'static str> {
    let mut log =
        BlockLog::try_build_from_segments(vec![(1, "A\n".into()), (3, "B\n".into())], 3, true)?;
    // Corrupt just the newline, preserving the validated byte length and UTF-8.
    let first = log.blocks.first_mut().ok_or("missing first block")?;
    first.payload = BlockPayload::Raw(Zeroizing::new(b"AX".to_vec()));
    assert_eq!(
        log.build_bounded_excerpt(),
        Err(LogZoomError::InvalidSliceFormat)
    );
    Ok(())
}
