//! Calendar parsing, complete CDA timestamps and ISO time boundaries.

use super::{ClinicalDate, MedicalError};

/// Parses ISO-8601 date (`YYYY-MM-DD`, ignoring an optional `T...` timestamp suffix).
pub fn parse_iso_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    let date_part = trimmed
        .get(..10)
        .ok_or_else(|| MedicalError::InvalidDate(raw.to_string()))?;
    let bytes = date_part.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let year = parse_ascii_digits(date_part.get(..4))?;
    let month = u8::try_from(parse_ascii_digits(date_part.get(5..7))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let day = u8::try_from(parse_ascii_digits(date_part.get(8..10))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    ClinicalDate::new(year, month, day)
}

/// Parses Russian calendar date (`DD.MM.YYYY`).
pub fn parse_ru_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    if trimmed.len() < 10 {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(2) != Some(&b'.') || bytes.get(5) != Some(&b'.') {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let day = u8::try_from(parse_ascii_digits(trimmed.get(..2))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let month = u8::try_from(parse_ascii_digits(trimmed.get(3..5))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let year = parse_ascii_digits(trimmed.get(6..10))?;
    ClinicalDate::new(year, month, day)
}

/// Reads an ISO, Russian or compact date prefix, ignoring any following text.
pub fn parse_any_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    if trimmed.len() >= 10 && trimmed.as_bytes().get(4) == Some(&b'-') {
        return parse_iso_date(trimmed);
    }
    if trimmed.len() >= 10 && trimmed.as_bytes().get(2) == Some(&b'.') {
        return parse_ru_date(trimmed);
    }
    if trimmed.len() >= 8 && trimmed.bytes().take(8).all(|b| b.is_ascii_digit()) {
        let year = parse_ascii_digits(trimmed.get(..4))?;
        let month = u8::try_from(parse_ascii_digits(trimmed.get(4..6))?)
            .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
        let day = u8::try_from(parse_ascii_digits(trimmed.get(6..8))?)
            .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
        return ClinicalDate::new(year, month, day);
    }
    Err(MedicalError::InvalidDate(raw.to_string()))
}

fn parse_ascii_digits(segment: Option<&str>) -> Result<i32, MedicalError> {
    let s = segment.ok_or_else(|| MedicalError::InvalidDate(String::new()))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MedicalError::InvalidDate(s.to_string()));
    }
    s.parse::<i32>()
        .map_err(|_| MedicalError::InvalidDate(s.to_string()))
}

/// XML replaces the entire trimmed value, so require a complete CDA timestamp
/// or one of the supported ISO and Russian date forms.
pub(crate) fn parse_hl7_ts_strict(value: &str) -> Option<ClinicalDate> {
    if value.as_bytes().get(4) == Some(&b'-') {
        let tail = value.get(10..)?;
        if !tail.is_empty() && iso_time_tail(tail) != Some("") {
            return None;
        }
    } else if value.as_bytes().get(2) == Some(&b'.') {
        if value.len() != 10 {
            return None;
        }
    } else if !valid_cda_suffix(value.get(8..)?) {
        return None;
    }
    parse_any_date(value).ok()
}

fn valid_cda_suffix(s: &str) -> bool {
    s.is_empty() || cda_time_tail(s) == Some("")
}

// HH[MM[SS[.fraction]]][Z|+HHMM|-HHMM]. Fractions require seconds.
fn cda_time_tail(s: &str) -> Option<&str> {
    let mut rest = take_pair(s, 23)?;
    if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        rest = take_pair(rest, 59)?;
        if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            rest = take_pair(rest, 59)?;
            if let Some(fraction) = rest.strip_prefix('.') {
                let tail = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
                if !(1..=9).contains(&(fraction.len() - tail.len())) {
                    return None;
                }
                rest = tail;
            }
        }
    }
    zone_tail(rest, "")
}

/// Returns the text after a valid ISO time, leaving the original suffix intact.
pub(crate) fn iso_time_tail(s: &str) -> Option<&str> {
    let minutes = take_pair(s.strip_prefix('T')?, 23)?.strip_prefix(':')?;
    let mut rest = take_pair(minutes, 59)?;
    if let Some(seconds) = rest.strip_prefix(':') {
        rest = take_pair(seconds, 59)?;
        if let Some(fraction) = rest.strip_prefix('.')
            && fraction.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            rest = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
        }
    }
    // A range can be followed by a raw date or its shifted T±Nd marker.
    // Keep the separator for the text scanner, even when the year resembles HHMM.
    if let Some(next) = rest.strip_prefix('-')
        && (!next.as_bytes().first().is_some_and(u8::is_ascii_digit)
            || next.as_bytes().get(4) == Some(&b'-'))
    {
        return Some(rest);
    }
    zone_tail(rest, ":").or_else(|| zone_tail(rest, ""))
}

fn zone_tail<'a>(s: &'a str, separator: &str) -> Option<&'a str> {
    if let Some(tail) = s.strip_prefix('Z') {
        return Some(tail);
    }
    let Some(offset) = s.strip_prefix(['+', '-']) else {
        return Some(s);
    };
    let minutes = take_pair(offset, 14)?.strip_prefix(separator)?;
    take_pair(minutes, if offset.starts_with("14") { 0 } else { 59 })
}

fn take_pair(s: &str, max: u8) -> Option<&str> {
    let (pair, tail) = s.split_at_checked(2)?;
    if !pair.bytes().all(|b| b.is_ascii_digit()) || pair.parse::<u8>().ok()? > max {
        return None;
    }
    Some(tail)
}
