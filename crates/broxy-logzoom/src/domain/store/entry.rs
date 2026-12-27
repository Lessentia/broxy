use broxy_vault::RefHandle;

use super::super::archive::blocks::{BlockCursor, BlockLog};
use super::super::window::LineMap;
use super::pattern::{index_line_starts, search_plain};
use super::slice_parse::{INCOMPLETE_NOTICE_PREFIX, TRUNCATION_NOTICE_PREFIX};
use super::{Extent, LogZoomError};

pub use super::slice_parse::{GrepMatch, RawSlice, SliceFormat, parse_numbered_slice};

/// Backing storage for one [`LogEntry`]: uncompressed plain text or compressed RAM blocks.
#[derive(Debug, Clone)]
pub(super) enum LogBody {
    Plain {
        cleaned: String,
        line_starts: Vec<usize>,
    },
    Blocked(BlockLog),
}

/// Indexed raw or block-compressed log stored in memory with single ANSI strip.
#[derive(Debug, Clone)]
pub struct LogEntry {
    handle: RefHandle,
    pub(super) body: LogBody,
    pub(super) map: LineMap,
    pub(super) stderr_start: usize,
    pub(super) extent: Extent,
    pub(super) omitted_lines: usize,
    pub(super) outcome: Option<super::ExitOutcome>,
    pub(super) expires_at_ms: u64,
}

impl LogEntry {
    /// Builds an indexed log entry from already ANSI-stripped text.
    #[must_use]
    pub fn from_cleaned(handle: RefHandle, cleaned: String, expires_at_ms: u64) -> Self {
        Self::indexed(handle, cleaned, expires_at_ms, Extent::Complete)
    }

    pub(super) fn indexed(
        handle: RefHandle,
        cleaned: String,
        expires_at_ms: u64,
        extent: Extent,
    ) -> Self {
        let line_starts = index_line_starts(&cleaned);
        let stderr_start = cleaned.len();
        Self {
            handle,
            body: LogBody::Plain {
                cleaned,
                line_starts,
            },
            map: LineMap::default(),
            stderr_start,
            expires_at_ms,
            outcome: None,
            omitted_lines: 0,
            extent,
        }
    }

    pub(super) fn from_blocks(
        handle: RefHandle,
        blocks: BlockLog,
        expires_at_ms: u64,
        extent: Extent,
    ) -> Self {
        let map = blocks.line_map().clone();
        let stderr_start = blocks.raw_bytes();
        Self {
            handle,
            body: LogBody::Blocked(blocks),
            map,
            stderr_start,
            expires_at_ms,
            outcome: None,
            omitted_lines: 0,
            extent,
        }
    }

    /// Returns the total number of lines indexed.
    #[must_use]
    pub fn line_count(&self) -> usize {
        match &self.body {
            LogBody::Plain { line_starts, .. } => line_starts.len(),
            LogBody::Blocked(blocks) => blocks.line_count(),
        }
    }

    /// Returns the retained RAM byte length of the stored log entry.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        match &self.body {
            LogBody::Plain { cleaned, .. } => cleaned.len(),
            LogBody::Blocked(blocks) => blocks.ram_bytes(),
        }
    }

    pub(super) fn capacity_bytes(&self) -> usize {
        match &self.body {
            LogBody::Plain { cleaned, .. } => cleaned.capacity(),
            LogBody::Blocked(blocks) => blocks.capacity_bytes(),
        }
    }

    /// Returns the handle associated with this log entry.
    #[must_use]
    pub const fn handle(&self) -> &RefHandle {
        &self.handle
    }

    /// Inclusive source lines. Numbered output includes a notice for omitted ranges.
    pub fn slice(&self, start: usize, end: usize) -> Result<String, LogZoomError> {
        let RawSlice {
            mut text,
            truncation_notice,
        } = self.view(start, end, SliceFormat::Numbered)?;
        if let Some(notice) = truncation_notice {
            text.push_str(&notice);
            text.push('\n');
        }
        Ok(text)
    }

    pub fn slice_raw(&self, start: usize, end: usize) -> Result<RawSlice, LogZoomError> {
        self.view(start, end, SliceFormat::Raw)
    }

    fn view(&self, start: usize, end: usize, format: SliceFormat) -> Result<RawSlice, LogZoomError> {
        if start == 0 || start > end {
            return Err(LogZoomError::InvalidRange { start, end });
        }
        let (start_line, end_line) = self.map.bounds(start, end, self.line_count());
        let mut text = String::new();
        match &self.body {
            LogBody::Plain { .. } => {
                self.append_plain_view(start_line, end_line, format, &mut text);
            }
            LogBody::Blocked(blocks) => {
                self.append_blocked_view(blocks, start_line, end_line, format, &mut text);
            }
        }
        let available = end_line + 1 - start_line;
        let truncation_notice = self.truncation_notice(start, end, available);
        Ok(RawSlice {
            text,
            truncation_notice,
        })
    }

    fn append_plain_view(
        &self,
        start_line: usize,
        end_line: usize,
        format: SliceFormat,
        text: &mut String,
    ) {
        for (offset, line) in self.rows(start_line, end_line).lines().enumerate() {
            let line_no = start_line + offset;
            if format == SliceFormat::Numbered {
                text.push_str(&format!("{}: ", self.map.source(line_no)));
            }
            text.push_str(line.trim_end_matches('\r'));
            text.push('\n');
        }
    }

    fn append_blocked_view(
        &self,
        blocks: &BlockLog,
        start_line: usize,
        end_line: usize,
        format: SliceFormat,
        text: &mut String,
    ) {
        blocks.for_each_row_in_range(start_line, end_line, |line_no, line| {
            if format == SliceFormat::Numbered {
                text.push_str(&format!("{}: ", self.map.source(line_no)));
            }
            text.push_str(line.trim_end_matches(['\r', '\n']));
            text.push('\n');
            true
        });
    }

    pub(super) fn missing(&self, start_line: usize, end_line: usize, available: usize) -> bool {
        let retained_end = self.map.source(self.line_count());
        let gap = available < end_line.min(retained_end).saturating_sub(start_line - 1);
        let needs_notice = match self.extent {
            Extent::Complete => false,
            Extent::Truncated => end_line > retained_end,
            Extent::TruncatedPartialLastLine => end_line >= retained_end,
        };
        gap || needs_notice
    }

    pub(super) fn omission_notice(&self) -> Option<String> {
        if self.omitted_lines == 0 {
            return None;
        }
        let unit = if self.omitted_lines == 1 {
            "line"
        } else {
            "lines"
        };
        Some(format!(
            "{INCOMPLETE_NOTICE_PREFIX}omitted {} malformed private JSON {unit}]",
            self.omitted_lines
        ))
    }

    fn truncation_notice(
        &self,
        start_line: usize,
        end_line: usize,
        available: usize,
    ) -> Option<String> {
        let missing = self.missing(start_line, end_line, available);
        if !missing {
            return self.omission_notice();
        }
        let retained_end = self.map.source(self.line_count());
        let bounds = if retained_end == 0 {
            "none".into()
        } else {
            self.map.ranges(self.line_count())
        };
        if self.omitted_lines > 0 {
            let unit = if self.omitted_lines == 1 {
                "line"
            } else {
                "lines"
            };
            return Some(format!(
                "{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}; omitted {} malformed private JSON {unit}]",
                self.omitted_lines
            ));
        }
        Some(format!("{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}]"))
    }

    fn rows(&self, first: usize, last: usize) -> &str {
        let LogBody::Plain {
            cleaned,
            line_starts,
        } = &self.body
        else {
            return "";
        };
        let offset = |index| line_starts.get(index).copied().unwrap_or(cleaned.len());
        cleaned
            .get(offset(first.saturating_sub(1))..offset(last))
            .unwrap_or("")
    }

    pub(super) fn row_str<'a>(&'a self, cursor: &'a mut BlockCursor, row: usize) -> &'a str {
        match &self.body {
            LogBody::Plain { .. } => self.rows(row, row),
            LogBody::Blocked(blocks) => cursor.row(blocks, row).unwrap_or(""),
        }
    }

    /// Visit unique matching rows before copying text. Returning false stops the scan.
    pub(super) fn search(
        &self,
        pattern: &str,
        visit: impl FnMut(usize, usize) -> bool,
    ) -> Result<(), LogZoomError> {
        match &self.body {
            LogBody::Plain {
                cleaned,
                line_starts,
            } => search_plain(cleaned, line_starts, &self.map, pattern, visit),
            LogBody::Blocked(blocks) => blocks.search(pattern, visit),
        }
    }

    /// Searches the full buffer in a single linear pass (literal substring search for plain
    /// literals, SIMD-prefiltered `regex-automata` for regex patterns; use `(?m)` for
    /// line-relative anchors) and resolves line numbers via O(log N) binary search.
    pub fn grep(&self, pattern: &str, max_matches: usize) -> Result<Vec<GrepMatch>, LogZoomError> {
        let mut matches = Vec::new();
        let mut cursor = BlockCursor::default();
        self.search(pattern, |line, _| {
            if matches.len() >= max_matches {
                return false;
            }
            matches.push(GrepMatch {
                line_number: self.map.source(line),
                text: self
                    .row_str(&mut cursor, line)
                    .trim_end_matches(['\r', '\n'])
                    .into(),
            });
            matches.len() < max_matches
        })?;
        Ok(matches)
    }
}
