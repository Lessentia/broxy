//! Shared slice formatting types and numbered-slice parser.

use super::super::window::CAPTURE_BYTES;
use super::{LogEntry, LogZoomError};

mod numbered;
pub use numbered::parse_numbered_slice;

/// Maximum UTF-8 bytes returned by a single `slice` / `slice_raw` response (`512 KiB`).
pub const MAX_SLICE_RESPONSE_BYTES: usize = CAPTURE_BYTES;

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

/// One matching line returned by [`super::LogStore::grep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrepMatch {
    pub line_number: usize,
    pub text: String,
}

const TRUNCATION_NOTICE_PREFIX: &str = "[broxy log truncated: ";
const INCOMPLETE_NOTICE_PREFIX: &str = "[broxy log incomplete: ";

/// Retained row offsets work for both formats, even when raw content looks numbered.
pub(super) struct SliceEmitState {
    format: SliceFormat,
    text: String,
    emitted: usize,
    pending_bytes: Option<usize>,
}

/// Completeness classification of the requested range and backing archive (P3).
pub(super) enum ArchiveNoticeKind {
    /// Requested range is present and the entire stored archive is complete.
    CompleteArchive { retained_end: usize },
    /// Requested range is present, but the overall stored archive has evictions or truncation.
    TruncatedInRange { bounds: String },
    /// Requested range itself spans missing, evicted, or partial lines.
    Missing { bounds: String },
}

#[derive(Debug, Clone, Copy)]
struct RowLimitInfo {
    line: usize,
    row_bytes: usize,
    next_after: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
enum SliceStop {
    BudgetReached { next: usize },
    OversizedRow(RowLimitInfo),
    NeedsSingleLineFetch(RowLimitInfo),
}

struct SliceLimit {
    emitted: Option<(usize, usize)>,
    stop: SliceStop,
    requested_end: usize,
}

impl SliceEmitState {
    pub(super) const fn new(format: SliceFormat) -> Self {
        Self {
            format,
            text: String::new(),
            emitted: 0,
            pending_bytes: None,
        }
    }

    pub(super) fn try_push_row(&mut self, source_line: usize, body: &str) -> bool {
        let prefix = match self.format {
            SliceFormat::Numbered => Some(format!("{source_line}: ")),
            SliceFormat::Raw => None,
        };
        let prefix_len = prefix.as_ref().map_or(0, String::len);
        let row_bytes = prefix_len.saturating_add(body.len()).saturating_add(1);
        if self.text.len().saturating_add(row_bytes) > MAX_SLICE_RESPONSE_BYTES {
            self.pending_bytes = Some(row_bytes);
            return false;
        }
        if let Some(prefix) = prefix {
            self.text.push_str(&prefix);
        }
        self.text.push_str(body);
        self.text.push('\n');
        self.emitted += 1;
        true
    }

    pub(super) fn finish(
        mut self,
        entry: &LogEntry,
        archive: &ArchiveNoticeKind,
        first: usize,
        requested_end: usize,
    ) -> Result<RawSlice, LogZoomError> {
        let required = format_slice_notice(archive, None, entry.omitted_lines);
        if self.pending_bytes.is_none() && self.fits(self.text.len(), required.as_deref()) {
            return Ok(RawSlice {
                text: self.text,
                truncation_notice: required,
            });
        }
        // Every continuation for an incomplete archive includes all retained bounds.
        // Make room once before reformatting a potentially long list for each short row.
        if let ArchiveNoticeKind::Missing { bounds }
        | ArchiveNoticeKind::TruncatedInRange { bounds } = archive
        {
            while !self.fits(self.text.len(), Some(bounds)) {
                self.pop_row()?;
            }
        }
        loop {
            let limit = self
                .pending_bytes
                .map(|bytes| self.limit(entry, first, requested_end, bytes, required.as_deref()));
            let notice = format_slice_notice(archive, limit, entry.omitted_lines);
            if self.fits(self.text.len(), notice.as_deref()) {
                return Ok(RawSlice {
                    text: self.text,
                    truncation_notice: notice,
                });
            }
            self.pop_row()?;
        }
    }

    fn fits(&self, bytes: usize, notice: Option<&str>) -> bool {
        let newline = usize::from(self.format == SliceFormat::Numbered);
        let overhead = notice.map_or(0, |note| note.len().saturating_add(newline));
        bytes.saturating_add(overhead) <= MAX_SLICE_RESPONSE_BYTES
    }

    fn pop_row(&mut self) -> Result<(), LogZoomError> {
        let rows = self
            .text
            .strip_suffix('\n')
            .ok_or(LogZoomError::InvalidSliceFormat)?;
        let start = rows.rfind('\n').map_or(0, |at| at + 1);
        self.pending_bytes = Some(self.text.len() - start);
        self.text.truncate(start);
        self.emitted = self
            .emitted
            .checked_sub(1)
            .ok_or(LogZoomError::InvalidSliceFormat)?;
        Ok(())
    }

    fn limit(
        &self,
        entry: &LogEntry,
        first: usize,
        requested_end: usize,
        row_bytes: usize,
        page_notice: Option<&str>,
    ) -> SliceLimit {
        let row = first + self.emitted;
        let line = entry.map.source(row);
        let emitted =
            (self.emitted > 0).then(|| (entry.map.source(first), entry.map.source(row - 1)));
        let next_after = (row < entry.line_count())
            .then(|| entry.map.source(row + 1))
            .filter(|&next| next <= requested_end);
        let info = RowLimitInfo {
            line,
            row_bytes,
            next_after,
        };
        let stop = if row_bytes > MAX_SLICE_RESPONSE_BYTES {
            SliceStop::OversizedRow(info)
        } else if emitted.is_some() && self.fits(row_bytes, page_notice) {
            SliceStop::BudgetReached { next: line }
        } else {
            // A gap elsewhere on this page need not affect a request for this row alone.
            let single = entry.archive_notice_kind(line, line, 1);
            let required = format_slice_notice(&single, None, entry.omitted_lines);
            if self.fits(row_bytes, required.as_deref()) {
                SliceStop::NeedsSingleLineFetch(info)
            } else {
                SliceStop::OversizedRow(info)
            }
        };
        SliceLimit {
            emitted,
            stop,
            requested_end,
        }
    }
}

pub(super) fn format_omission_notice(omitted_lines: usize) -> Option<String> {
    if omitted_lines == 0 {
        return None;
    }
    let unit = if omitted_lines == 1 { "line" } else { "lines" };
    Some(format!(
        "{INCOMPLETE_NOTICE_PREFIX}omitted {omitted_lines} malformed private JSON {unit}]"
    ))
}

fn format_limit_detail(limit: SliceLimit) -> String {
    let SliceLimit {
        emitted,
        stop,
        requested_end: end,
    } = limit;
    let cap = MAX_SLICE_RESPONSE_BYTES;
    let emitted_prefix = || {
        emitted.map_or_else(String::new, |(a, b)| {
            format!("response limit {cap} bytes reached, emitted lines {a}..={b}; ")
        })
    };
    match stop {
        SliceStop::BudgetReached { next } => match emitted {
            Some((a, b)) => {
                format!(
                    "response limit {cap} bytes reached, emitted lines {a}..={b}, next {next}..={end}"
                )
            }
            None => format!("response limit {cap} bytes reached, next {next}..={end}"),
        },
        SliceStop::OversizedRow(info) => {
            let head = emitted_prefix();
            let tail = info
                .next_after
                .map_or_else(String::new, |n| format!(", next {n}..={end}"));
            format!(
                "{head}line {} ({} bytes) exceeds response limit {cap} bytes, \
                 cannot emit complete line{tail}",
                info.line, info.row_bytes
            )
        }
        SliceStop::NeedsSingleLineFetch(info) => {
            let head = emitted_prefix();
            let tail = info
                .next_after
                .map_or_else(String::new, |n| format!(", then next {n}..={end}"));
            format!(
                "{head}line {} ({} bytes) cannot fit with continuation notice in {cap} bytes, \
                 fetch single line {}..={}{tail}",
                info.line, info.row_bytes, info.line, info.line
            )
        }
    }
}

fn format_slice_notice(
    archive: &ArchiveNoticeKind,
    limit: Option<SliceLimit>,
    omitted_lines: usize,
) -> Option<String> {
    let omitted = if omitted_lines > 0 {
        let unit = if omitted_lines == 1 { "line" } else { "lines" };
        format!("; omitted {omitted_lines} malformed private JSON {unit}")
    } else {
        String::new()
    };
    match (archive, limit) {
        (
            ArchiveNoticeKind::CompleteArchive { .. } | ArchiveNoticeKind::TruncatedInRange { .. },
            None,
        ) => format_omission_notice(omitted_lines),
        (ArchiveNoticeKind::CompleteArchive { retained_end }, Some(limit)) => {
            let detail = format_limit_detail(limit);
            Some(format!(
                "{TRUNCATION_NOTICE_PREFIX}{detail}; archive complete 1..={retained_end}{omitted}]"
            ))
        }
        (
            ArchiveNoticeKind::TruncatedInRange { bounds } | ArchiveNoticeKind::Missing { bounds },
            Some(limit),
        ) => {
            let detail = format_limit_detail(limit);
            Some(format!(
                "{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}; {detail}{omitted}]"
            ))
        }
        (ArchiveNoticeKind::Missing { bounds }, None) => Some(format!(
            "{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}{omitted}]"
        )),
    }
}
