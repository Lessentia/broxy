//! Shared slice formatting types and numbered-slice parser.

use super::super::window::CAPTURE_BYTES;
use super::LogZoomError;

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

/// Tracks emitted source-line coordinates and byte-budget stop point during `LogEntry::view`.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct SliceEmitState {
    emitted_first: Option<usize>,
    emitted_last: Option<usize>,
    next_unemitted: Option<usize>,
}

/// Completeness classification of the requested range in the backing archive (P3).
pub(super) enum ArchiveNoticeKind {
    Complete { retained_end: usize },
    Missing { bounds: String },
}

/// Source-line continuation coordinates when a slice stops at [`MAX_SLICE_RESPONSE_BYTES`].
pub(super) struct ResponseLimitSpan {
    emitted_first: usize,
    emitted_last: usize,
    next: usize,
    requested_end: usize,
}

impl SliceEmitState {
    pub(super) fn try_push_row(
        &mut self,
        text: &mut String,
        source_line: usize,
        body: &str,
        format: SliceFormat,
    ) -> bool {
        let prefix = match format {
            SliceFormat::Numbered => Some(format!("{source_line}: ")),
            SliceFormat::Raw => None,
        };
        let prefix_len = prefix.as_ref().map_or(0, String::len);
        let row_bytes = prefix_len.saturating_add(body.len()).saturating_add(1);
        if !text.is_empty() && text.len().saturating_add(row_bytes) > MAX_SLICE_RESPONSE_BYTES {
            self.next_unemitted = Some(source_line);
            return false;
        }
        if let Some(prefix) = prefix {
            text.push_str(&prefix);
        }
        text.push_str(body);
        text.push('\n');
        self.emitted_first.get_or_insert(source_line);
        self.emitted_last = Some(source_line);
        true
    }

    pub(super) fn limit_span(self, requested_end: usize) -> Option<ResponseLimitSpan> {
        Some(ResponseLimitSpan {
            emitted_first: self.emitted_first?,
            emitted_last: self.emitted_last?,
            next: self.next_unemitted?,
            requested_end,
        })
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

pub(super) fn format_slice_notice(
    archive: ArchiveNoticeKind,
    limit: Option<ResponseLimitSpan>,
    omitted_lines: usize,
) -> Option<String> {
    let omitted_suffix = if omitted_lines > 0 {
        let unit = if omitted_lines == 1 { "line" } else { "lines" };
        format!("; omitted {omitted_lines} malformed private JSON {unit}")
    } else {
        String::new()
    };
    match (archive, limit) {
        (ArchiveNoticeKind::Complete { .. }, None) => format_omission_notice(omitted_lines),
        (ArchiveNoticeKind::Complete { retained_end }, Some(span)) => Some(format!(
            "{TRUNCATION_NOTICE_PREFIX}response limit {MAX_SLICE_RESPONSE_BYTES} bytes reached, \
             emitted lines {}..={}, next {}..={}; archive complete 1..={retained_end}{omitted_suffix}]",
            span.emitted_first, span.emitted_last, span.next, span.requested_end
        )),
        (ArchiveNoticeKind::Missing { bounds }, None) => Some(format!(
            "{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}{omitted_suffix}]"
        )),
        (ArchiveNoticeKind::Missing { bounds }, Some(span)) => Some(format!(
            "{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}; response limit \
             {MAX_SLICE_RESPONSE_BYTES} bytes reached, emitted lines {}..={}, \
             next {}..={}{omitted_suffix}]",
            span.emitted_first, span.emitted_last, span.next, span.requested_end
        )),
    }
}

/// Decodes a numbered slice returned by [`super::LogEntry::slice`] into raw lines and any trailing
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
