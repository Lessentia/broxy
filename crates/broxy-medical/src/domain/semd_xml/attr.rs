//! XML 1.0 names and attribute spans within one already delimited tag.

use super::super::timeline::{
    ClinicalDate, RelativeDay, TimelineAnchor, parse_any_date, parse_hl7_ts_strict,
};
use super::MedicalError;
use super::entity::decode;

struct XmlAttrSpan {
    name_start: usize,
    name_end: usize,
    val_start: usize,
    val_end: usize,
    next_pos: usize,
}

/// Parses an XML 1.0 `Name` starting at `start` (fast ASCII path plus full Unicode
/// `NameStartChar` / `NameChar` per W3C XML 1.0 5th ed. §2.3).
pub(super) fn parse_xml_name_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let first = *bytes.get(start)?;
    let mut end = if first.is_ascii() {
        if !is_ascii_name_start(first) {
            return None;
        }
        start + 1
    } else {
        let ch = input.get(start..)?.chars().next()?;
        if !is_unicode_name_start(ch) {
            return None;
        }
        start + ch.len_utf8()
    };

    while let Some(&b) = bytes.get(end) {
        if b.is_ascii() {
            if is_ascii_name_char(b) {
                end += 1;
            } else {
                break;
            }
        } else if let Some(ch) = input.get(end..).and_then(|s| s.chars().next())
            && is_unicode_name_char(ch)
        {
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    Some(end)
}

pub(super) fn declares_hl7(tag: &str) -> bool {
    attributes(tag).any(|attr| {
        tag.get(attr.name_start..attr.name_end)
            .is_some_and(|name| name == "xmlns" || name.starts_with("xmlns:"))
            && tag.get(attr.val_start..attr.val_end) == Some("urn:hl7-org:v3")
    })
}

/// Locate the time to replace, rejecting dates with malformed suffixes.
pub(super) fn find_shifted_value_span(
    tag: &str,
    anchor: TimelineAnchor,
) -> Result<Option<(usize, usize, RelativeDay)>, MedicalError> {
    let mut shifted = None;
    for attr in attributes(tag) {
        if tag.get(attr.name_start..attr.name_end) != Some("value") {
            continue;
        }
        let raw = super::span(tag, attr.val_start, attr.val_end)?;
        let Some(date) = parse_time_value(raw)? else {
            continue;
        };
        if shifted.is_some() {
            return Err(MedicalError::MalformedXml("multiple time values".into()));
        }
        shifted = Some((attr.val_start, attr.val_end, anchor.shift(date)?));
    }
    Ok(shifted)
}

fn parse_time_value(raw: &str) -> Result<Option<ClinicalDate>, MedicalError> {
    let decoded = decode(raw);
    let (date, trimmed) = match &decoded {
        Ok(value) => {
            let trimmed = value.trim();
            (parse_hl7_ts_strict(trimmed), trimmed)
        }
        Err(partial) => (None, partial.trim()),
    };
    // A malformed suffix can hide the date from the free-text pass.
    if date.is_none() && parse_any_date(trimmed).is_ok() {
        return Err(MedicalError::MalformedXml("invalid date suffix".into()));
    }
    Ok(date)
}

fn attributes(tag: &str) -> impl Iterator<Item = XmlAttrSpan> + '_ {
    let mut pos = parse_xml_name_end(tag, 1);
    std::iter::from_fn(move || {
        let attr = parse_next_xml_attr(tag, tag.as_bytes(), pos?)?;
        pos = Some(attr.next_pos);
        Some(attr)
    })
}

fn parse_next_xml_attr(tag: &str, bytes: &[u8], from: usize) -> Option<XmlAttrSpan> {
    let name_start = skip_xml_ws(bytes, from);
    if name_start == from {
        return None;
    }
    if matches!(bytes.get(name_start).copied(), None | Some(b'>' | b'/')) {
        return None;
    }
    let name_end = parse_xml_name_end(tag, name_start)?;
    let eq_pos = skip_xml_ws(bytes, name_end);
    if bytes.get(eq_pos) != Some(&b'=') {
        return None;
    }
    let quote_pos = skip_xml_ws(bytes, eq_pos + 1);
    let quote_byte = bytes.get(quote_pos).copied()?;
    let quote_char = if quote_byte == b'"' {
        '"'
    } else if quote_byte == b'\'' {
        '\''
    } else {
        return None;
    };
    let val_start = quote_pos + 1;
    let end_rel = tag.get(val_start..)?.find(quote_char)?;
    let val_end = val_start + end_rel;
    Some(XmlAttrSpan {
        name_start,
        name_end,
        val_start,
        val_end,
        next_pos: val_end + 1,
    })
}

fn skip_xml_ws(bytes: &[u8], mut pos: usize) -> usize {
    while bytes.get(pos).copied().is_some_and(is_xml_ws) {
        pos += 1;
    }
    pos
}

pub(super) fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_ascii_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || matches!(b, b'_' | b':')
}

fn is_ascii_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-' | b'.')
}

fn is_unicode_name_start(c: char) -> bool {
    matches!(
        c,
        '\u{C0}'..='\u{D6}'
            | '\u{D8}'..='\u{F6}'
            | '\u{F8}'..='\u{2FF}'
            | '\u{370}'..='\u{37D}'
            | '\u{37F}'..='\u{1FFF}'
            | '\u{200C}'..='\u{200D}'
            | '\u{2070}'..='\u{218F}'
            | '\u{2C00}'..='\u{2FEF}'
            | '\u{3001}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FDCF}'
            | '\u{FDF0}'..='\u{FFFD}'
            | '\u{10000}'..='\u{EFFFF}'
    )
}

fn is_unicode_name_char(c: char) -> bool {
    is_unicode_name_start(c)
        || matches!(
            c,
            '\u{B7}' | '\u{0300}'..='\u{036F}' | '\u{203F}'..='\u{2040}'
        )
}
