use broxy_vault::RefHandle;
use regex_automata::meta::Regex;

use super::super::archive::blocks::{BlockCursor, BlockLog};
use super::super::window::LineMap;
use super::{Extent, LogZoomError, pattern_error};

/// Output formatting mode for log slice and grep views (P3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SliceFormat {
    /// Prefix each line with its 1-based line number (`N: ...`).
    Numbered,
    /// Emit exact redacted line contents without `N: ` prefixes.
    Raw,
}

/// Raw log slice separating line contents from any truncation disclosure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSlice {
    pub text: String,
    pub truncation_notice: Option<String>,
}

const TRUNCATION_NOTICE_PREFIX: &str = "[broxy log truncated: ";
const INCOMPLETE_NOTICE_PREFIX: &str = "[broxy log incomplete: ";

/// Decodes a numbered slice returned by [`LogEntry::slice`] into raw lines and any trailing
/// truncation notice without altering literal log content.
pub fn parse_numbered_slice(numbered: &str, start_line: usize) -> Result<RawSlice, LogZoomError> {
    if start_line == 0 {
        return Err(LogZoomError::InvalidRange { start: 0, end: 0 });
    }
    let mut text = String::with_capacity(numbered.len());
    let mut truncation_notice = None;
    let mut expected = start_line;
    let mut rows = numbered.split_inclusive('\n').peekable();
    while let Some(row) = rows.next() {
        let prefix = format!("{expected}: ");
        if let Some(body) = row.strip_prefix(&prefix) {
            if !body.ends_with('\n') {
                return Err(LogZoomError::InvalidSliceFormat);
            }
            text.push_str(body);
            expected = expected
                .checked_add(1)
                .ok_or(LogZoomError::InvalidSliceFormat)?;
        } else if rows.peek().is_none()
            && (row.starts_with(TRUNCATION_NOTICE_PREFIX)
                || row.starts_with(INCOMPLETE_NOTICE_PREFIX))
            && row.ends_with("]\n")
        {
            truncation_notice = Some(row.trim_end_matches('\n').to_owned());
        } else {
            return Err(LogZoomError::InvalidSliceFormat);
        }
    }
    Ok(RawSlice {
        text,
        truncation_notice,
    })
}

/// One matching line returned by [`super::LogStore::grep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrepMatch {
    pub line_number: usize,
    pub text: String,
}

/// Backing storage for one [`LogEntry`]: uncompressed plain text or compressed RAM blocks.
#[derive(Debug, Clone)]
pub(super) enum LogBody {
    Plain { cleaned: String, line_starts: Vec<usize> },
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
        handle: RefHandle, cleaned: String, expires_at_ms: u64, extent: Extent,
    ) -> Self {
        let line_starts = index_line_starts(&cleaned);
        let stderr_start = cleaned.len();
        Self {
            handle, body: LogBody::Plain { cleaned, line_starts }, map: LineMap::default(),
            stderr_start, expires_at_ms, outcome: None, omitted_lines: 0, extent,
        }
    }

    pub(super) fn from_blocks(
        handle: RefHandle, blocks: BlockLog, expires_at_ms: u64, extent: Extent,
    ) -> Self {
        let map = blocks.line_map();
        let stderr_start = blocks.raw_bytes();
        Self {
            handle, body: LogBody::Blocked(blocks), map, stderr_start,
            expires_at_ms, outcome: None, omitted_lines: 0, extent,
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
        let RawSlice { mut text, truncation_notice } = self.view(start, end, SliceFormat::Numbered)?;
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
            LogBody::Plain { .. } => self.append_plain_view(start_line, end_line, format, &mut text),
            LogBody::Blocked(blocks) => {
                self.append_blocked_view(blocks, start_line, end_line, format, &mut text);
            }
        }
        let available = end_line + 1 - start_line;
        let truncation_notice = self.truncation_notice(start, end, available);
        Ok(RawSlice { text, truncation_notice })
    }

    fn append_plain_view(
        &self, start_line: usize, end_line: usize, format: SliceFormat, text: &mut String,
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
        &self, blocks: &BlockLog, start_line: usize, end_line: usize,
        format: SliceFormat, text: &mut String,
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
        let unit = if self.omitted_lines == 1 { "line" } else { "lines" };
        Some(format!(
            "{INCOMPLETE_NOTICE_PREFIX}omitted {} malformed private JSON {unit}]",
            self.omitted_lines
        ))
    }

    fn truncation_notice(&self, start_line: usize, end_line: usize, available: usize) -> Option<String> {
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
            let unit = if self.omitted_lines == 1 { "line" } else { "lines" };
            return Some(format!(
                "{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}; omitted {} malformed private JSON {unit}]",
                self.omitted_lines
            ));
        }
        Some(format!("{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}]"))
    }

    fn rows(&self, first: usize, last: usize) -> &str {
        let LogBody::Plain { cleaned, line_starts } = &self.body else { return ""; };
        let offset = |index| line_starts.get(index).copied().unwrap_or(cleaned.len());
        cleaned.get(offset(first.saturating_sub(1))..offset(last)).unwrap_or("")
    }

    pub(super) fn row_str<'a>(&'a self, cursor: &'a mut BlockCursor, row: usize) -> &'a str {
        match &self.body {
            LogBody::Plain { .. } => self.rows(row, row),
            LogBody::Blocked(blocks) => cursor.row(blocks, row).unwrap_or(""),
        }
    }

    /// Visit unique matching rows before copying text. Returning false stops the scan.
    pub(super) fn search(
        &self, pattern: &str, mut visit: impl FnMut(usize, usize) -> bool,
    ) -> Result<(), LogZoomError> {
        let (cleaned, line_starts) = match &self.body {
            LogBody::Plain { cleaned, line_starts } => (cleaned, line_starts),
            LogBody::Blocked(blocks) => return blocks.search(pattern, visit),
        };
        let row = |at| line_starts.partition_point(|&s| s <= at);
        // Each start row consumes one hit. Later alternatives starting on the
        // same row can cross additional lines. Emit only after the row closes.
        let mut pending: Option<(usize, usize)> = None;
        let mut accept = |start: usize, end: usize| {
            let line = row(start);
            if line == 0 { return true; }
            let last = row(end.saturating_sub(1).max(start));
            if let Some((first, furthest)) = &mut pending
                && *first == line
            {
                *furthest = (*furthest).max(last);
                return true;
            }
            pending.replace((line, last)).is_none_or(|(a, b)| visit(a, b))
        };
        if !pattern.is_empty() && !pattern.bytes().any(|b| b"\n\r\\.+*?()|[]{}^$".contains(&b)) {
            for (at, text) in cleaned.match_indices(pattern) {
                if !accept(at, at + text.len()) { return Ok(()); }
            }
        } else {
            let regex = Regex::new(pattern).map_err(|err| pattern_error(&err, pattern))?;
            // Post-filtering a greedy match across a gap also discards valid
            // hits inside it. A bounded span keeps whole-transcript anchors.
            let mut start = 0;
            for stop in self.map.segment_ends(self.line_count()) {
                let end = line_starts.get(stop).copied().unwrap_or(cleaned.len());
                let input = regex_automata::Input::new(cleaned).span(start..end);
                for hit in regex.find_iter(input) {
                    if hit.start() == end && end < cleaned.len() { break; }
                    if !accept(hit.start(), hit.end()) { return Ok(()); }
                }
                start = end;
            }
        }
        if let Some((first, last)) = pending {
            visit(first, last);
        }
        Ok(())
    }

    /// Searches the full buffer in a single linear pass (literal substring search for plain
    /// literals, SIMD-prefiltered `regex-automata` for regex patterns; use `(?m)` for
    /// line-relative anchors) and resolves line numbers via O(log N) binary search.
    pub fn grep(&self, pattern: &str, max_matches: usize) -> Result<Vec<GrepMatch>, LogZoomError> {
        let mut matches = Vec::new();
        let mut cursor = BlockCursor::default();
        self.search(pattern, |line, _| {
            if matches.len() >= max_matches { return false; }
            matches.push(GrepMatch {
                line_number: self.map.source(line),
                text: self.row_str(&mut cursor, line).trim_end_matches(['\r', '\n']).into(),
            });
            matches.len() < max_matches
        })?;
        Ok(matches)
    }
}

fn index_line_starts(text: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut offset = 0;
    for row in text.split_inclusive('\n') {
        starts.push(offset);
        offset += row.len();
    }
    starts
}
