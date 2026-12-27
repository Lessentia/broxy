//! Shared slice formatting types and numbered-slice parser.

use super::LogZoomError;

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

pub(super) const TRUNCATION_NOTICE_PREFIX: &str = "[broxy log truncated: ";
pub(super) const INCOMPLETE_NOTICE_PREFIX: &str = "[broxy log incomplete: ";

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
