//! Pure text rewriting helpers shifting calendar dates to `T±Nd` and restoring them locally.

use super::timeline::{ClinicalDate, RelativeDay, TimelineAnchor};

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
        if let Some((rel, consumed)) = match_shiftable_date_at(bytes, idx, anchor) {
            out.push_str(text.get(chunk_start..idx).unwrap_or(""));
            write_marker(&mut out, rel);
            count += 1;
            idx += consumed;
            chunk_start = idx;
            continue;
        }
        idx += 1;
    }
    out.push_str(text.get(chunk_start..).unwrap_or(""));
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
        {
            out.push_str(text.get(chunk_start..pos).unwrap_or(""));
            write_date(&mut out, date, use_russian_format);
            cursor = pos + consumed;
            chunk_start = cursor;
            continue;
        }
        cursor = pos + 1;
    }
    out.push_str(text.get(chunk_start..).unwrap_or(""));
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
    push_u32(out, days.unsigned_abs());
    out.push('d');
}

fn write_date(out: &mut String, date: ClinicalDate, use_russian_format: bool) {
    if use_russian_format {
        push_2_digits(out, date.day());
        out.push('.');
        push_2_digits(out, date.month());
        out.push('.');
        push_4_digits(out, date.year());
    } else {
        push_4_digits(out, date.year());
        out.push('-');
        push_2_digits(out, date.month());
        out.push('-');
        push_2_digits(out, date.day());
    }
}

fn digit_char(d: u32) -> char {
    match d {
        0 => '0',
        1 => '1',
        2 => '2',
        3 => '3',
        4 => '4',
        5 => '5',
        6 => '6',
        7 => '7',
        8 => '8',
        _ => '9',
    }
}

fn push_u32(out: &mut String, mut value: u32) {
    let mut buf = ['0'; 10];
    let mut len = 0usize;
    loop {
        if let Some(slot) = buf.get_mut(len) {
            *slot = digit_char(value % 10);
            len += 1;
        }
        value /= 10;
        if value == 0 {
            break;
        }
    }
    while len > 0 {
        len -= 1;
        if let Some(&ch) = buf.get(len) {
            out.push(ch);
        }
    }
}

fn push_2_digits(out: &mut String, value: u8) {
    let v = u32::from(value);
    out.push(digit_char((v / 10) % 10));
    out.push(digit_char(v % 10));
}

fn push_4_digits(out: &mut String, value: i32) {
    let v = value.unsigned_abs();
    out.push(digit_char((v / 1000) % 10));
    out.push(digit_char((v / 100) % 10));
    out.push(digit_char((v / 10) % 10));
    out.push(digit_char(v % 10));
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
    if bytes.get(end).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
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
