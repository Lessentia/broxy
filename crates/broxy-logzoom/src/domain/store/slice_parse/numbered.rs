//! Decode only the sequence of source rows justified by the final notice.

use super::{INCOMPLETE_NOTICE_PREFIX, LogZoomError, RawSlice, TRUNCATION_NOTICE_PREFIX};
use LogZoomError::InvalidSliceFormat;

/// Decode a numbered slice while preserving notice-like text inside each row.
pub fn parse_numbered_slice(numbered: &str, start_line: usize) -> Result<RawSlice, LogZoomError> {
    if start_line == 0 {
        return Err(LogZoomError::InvalidRange { start: 0, end: 0 });
    }
    let mut rows = numbered.split_inclusive('\n');
    let notice = rows.clone().next_back().filter(|row| {
        row.ends_with("]\n")
            && (row.starts_with(TRUNCATION_NOTICE_PREFIX)
                || row.starts_with(INCOMPLETE_NOTICE_PREFIX))
    });
    if notice.is_some() {
        rows.next_back();
    }
    let mut expected = retained_ranges(notice)?
        .into_iter()
        .flat_map(|(first, last)| first.max(start_line)..=last);
    let mut text = String::with_capacity(numbered.len());
    for row in rows {
        let line = expected.next().ok_or(InvalidSliceFormat)?;
        let body = row
            .strip_prefix(&format!("{line}: "))
            .ok_or(InvalidSliceFormat)?;
        if !body.ends_with('\n') {
            return Err(InvalidSliceFormat);
        }
        text.push_str(body);
    }
    Ok(RawSlice {
        text,
        truncation_notice: notice.map(|row| row.trim_end_matches('\n').to_owned()),
    })
}

fn retained_ranges(notice: Option<&str>) -> Result<Vec<(usize, usize)>, LogZoomError> {
    let Some(detail) = notice
        .and_then(|row| row.strip_prefix(TRUNCATION_NOTICE_PREFIX))
        .and_then(|body| body.strip_prefix("retained lines "))
        .and_then(|rest| rest.strip_suffix("]\n"))
    else {
        return Ok(vec![(1, usize::MAX)]);
    };
    let bounds = detail.split_once(';').map_or(detail, |(bounds, _)| bounds);
    let mut ranges = Vec::new();
    if bounds == "none" {
        return Ok(ranges);
    }
    let mut previous_end = 0;
    for range in bounds.split(", ") {
        let (start, end) = range.split_once("..=").ok_or(InvalidSliceFormat)?;
        let first = start.parse::<usize>().map_err(|_| InvalidSliceFormat)?;
        let last = end.parse::<usize>().map_err(|_| InvalidSliceFormat)?;
        if first <= previous_end || last < first || range != format!("{first}..={last}") {
            return Err(InvalidSliceFormat);
        }
        ranges.push((first, last));
        previous_end = last;
    }
    Ok(ranges)
}
