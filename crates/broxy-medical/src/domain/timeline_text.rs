//! Pure text rewriting helpers shifting calendar dates to `T±Nd` and restoring them locally.

use super::timeline::{ClinicalDate, RelativeDay, TimelineAnchor, iso_time_tail};

/// Replaces all ISO (`YYYY-MM-DD`) and Russian (`DD.MM.YYYY`) dates in `text` with `T±Nd` markers.
/// Returns the rewritten text and the count of shifted dates.
#[must_use]
pub fn shift_text_dates(text: &str, anchor: TimelineAnchor) -> (String, usize) {
    let bytes = text.as_bytes();
    let limit = bytes.len().saturating_sub(9);
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut chunk_start = 0usize;
    let mut idx = 0usize;

    while idx < limit {
        if let Some((rel, consumed)) = match_shiftable_date_at(bytes, idx, anchor)
            && let Some(chunk) = text.get(chunk_start..idx)
        {
            out.push_str(chunk);
            write_marker(&mut out, rel);
            count += 1;
            idx += consumed;
            chunk_start = idx;
            continue;
        }
        idx += 1;
    }
    if let Some(tail) = text.get(chunk_start..) {
        out.push_str(tail);
    }
    (out, count)
}

/// Counts all shiftable ISO (`YYYY-MM-DD`) and Russian (`DD.MM.YYYY`) dates in `text`
/// without allocating an output buffer.
#[must_use]
pub fn count_text_dates(text: &str, anchor: TimelineAnchor) -> usize {
    let bytes = text.as_bytes();
    let limit = bytes.len().saturating_sub(9);
    let mut count = 0usize;
    let mut idx = 0usize;

    while idx < limit {
        if let Some((_, consumed)) = match_shiftable_date_at(bytes, idx, anchor) {
            count += 1;
            idx += consumed;
            continue;
        }
        idx += 1;
    }
    count
}

/// Restores `T±Nd` markers back to Russian `DD.MM.YYYY` (or ISO `YYYY-MM-DD`) dates locally.
#[must_use]
pub fn relink_markers(text: &str, anchor: TimelineAnchor, use_russian_format: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut chunk_start = 0usize;
    let mut cursor = 0usize;

    while let Some(rel_pos) = text.get(cursor..).and_then(|s| s.find('T')) {
        let pos = cursor + rel_pos;
        let left_ok = pos == 0
            || bytes
                .get(pos - 1)
                .is_none_or(|b| !b.is_ascii_alphanumeric());
        if left_ok
            && let Some((rel, consumed)) = try_match_marker_at(text, bytes, pos)
            && let Ok(date) = anchor.unshift(rel)
            && let Some(chunk) = text.get(chunk_start..pos)
        {
            out.push_str(chunk);
            write_date(&mut out, date, use_russian_format);
            cursor = pos + consumed;
            chunk_start = cursor;
            continue;
        }
        cursor = pos + 1;
    }
    if let Some(tail) = text.get(chunk_start..) {
        out.push_str(tail);
    }
    out
}

pub(crate) fn write_marker(out: &mut String, rel: RelativeDay) {
    let days = rel.days();
    out.push('T');
    if days >= 0 {
        out.push('+');
    } else {
        out.push('-');
    }
    push_decimal(out, days.unsigned_abs(), 1);
    out.push('d');
}

fn write_date(out: &mut String, date: ClinicalDate, use_russian_format: bool) {
    if use_russian_format {
        push_decimal(out, u32::from(date.day()), 2);
        out.push('.');
        push_decimal(out, u32::from(date.month()), 2);
        out.push('.');
        push_decimal(out, date.year().unsigned_abs(), 4);
    } else {
        push_decimal(out, date.year().unsigned_abs(), 4);
        out.push('-');
        push_decimal(out, u32::from(date.month()), 2);
        out.push('-');
        push_decimal(out, u32::from(date.day()), 2);
    }
}

fn push_decimal(out: &mut String, mut value: u32, min_width: usize) {
    let mut buf = ['0'; 10];
    let mut len = 0usize;
    while let (Some(slot), Ok(digit)) = (buf.get_mut(len), u8::try_from(value % 10)) {
        *slot = char::from(b'0' + digit);
        len += 1;
        value /= 10;
        if value == 0 && len >= min_width {
            break;
        }
    }
    out.extend(buf.into_iter().take(len).rev());
}

fn match_shiftable_date_at(
    bytes: &[u8],
    idx: usize,
    anchor: TimelineAnchor,
) -> Option<(RelativeDay, usize)> {
    if !bytes.get(idx).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let left_ok = idx == 0 || bytes.get(idx - 1).is_none_or(|b| !b.is_ascii_digit());
    if !left_ok {
        return None;
    }
    let (date, consumed) = try_match_date_at(bytes, idx)?;
    let rel = anchor.shift(date).ok()?;
    Some((rel, consumed))
}

fn try_match_date_at(bytes: &[u8], idx: usize) -> Option<(ClinicalDate, usize)> {
    let end = idx.checked_add(10)?;
    let slice = bytes.get(idx..end)?;
    if bytes.get(end).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    if !slice.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    if slice.get(4) == Some(&b'-') && slice.get(7) == Some(&b'-') {
        let year = parse_4_digits(slice.get(..4)?)?;
        let month = parse_2_digits(slice.get(5..7)?)?;
        let day = parse_2_digits(slice.get(8..10)?)?;
        return ClinicalDate::new(year, month, day).ok().map(|d| (d, 10));
    }
    if slice.get(2) == Some(&b'.') && slice.get(5) == Some(&b'.') {
        let day = parse_2_digits(slice.get(..2)?)?;
        let month = parse_2_digits(slice.get(3..5)?)?;
        let year = parse_4_digits(slice.get(6..10)?)?;
        return ClinicalDate::new(year, month, day).ok().map(|d| (d, 10));
    }
    None
}

fn try_match_marker_at(text: &str, bytes: &[u8], idx: usize) -> Option<(RelativeDay, usize)> {
    if bytes.get(idx) != Some(&b'T') {
        return None;
    }
    if !matches!(bytes.get(idx + 1), Some(b'+' | b'-')) {
        return None;
    }
    let mut pos = idx + 2;
    while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
        pos += 1;
    }
    if pos == idx + 2 || bytes.get(pos) != Some(&b'd') {
        return None;
    }
    let end = pos + 1;
    // Shifting preserves the ISO time verbatim. Its leading T is a boundary
    // only for a real clock time, never for words or a second adjacent marker.
    if bytes.get(end).is_some_and(u8::is_ascii_alphanumeric) {
        let tail = iso_time_tail(text.get(end..)?)?;
        if tail
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        {
            return None;
        }
    }
    let days = text.get(idx + 1..pos)?.parse::<i32>().ok()?;
    Some((RelativeDay::new(days), end - idx))
}

fn digit_val(b: u8) -> Option<u8> {
    b.checked_sub(b'0').filter(|&d| d <= 9)
}

fn parse_2_digits(slice: &[u8]) -> Option<u8> {
    let d0 = digit_val(*slice.first()?)?;
    let d1 = digit_val(*slice.get(1)?)?;
    Some(d0 * 10 + d1)
}

fn parse_4_digits(slice: &[u8]) -> Option<i32> {
    let hi = i32::from(parse_2_digits(slice.get(..2)?)?);
    let lo = i32::from(parse_2_digits(slice.get(2..4)?)?);
    Some(hi * 100 + lo)
}
