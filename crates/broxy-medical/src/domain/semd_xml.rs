//! Namespace-aware structural SEMD (HL7 CDA R2) XML header stripping and `effectiveTime` shifting.

use super::error::MedicalError;
use super::timeline::{RelativeDay, TimelineAnchor, parse_any_date};
use super::timeline_text::write_marker;

const SEMD_STRIP_ELEMENTS: &[&str] = &[
    "recordTarget",
    "author",
    "dataEnterer",
    "informant",
    "custodian",
    "legalAuthenticator",
    "authenticator",
    "participant",
    "providerOrganization",
];

/// Returns true when `raw` looks like an HL7 CDA R2 / SEMD XML document (with or without
/// an XML namespace prefix such as `<cda:ClinicalDocument>` or `<hl7:recordTarget>`).
#[must_use]
pub fn looks_like_semd_xml(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    if !trimmed.starts_with('<') {
        return false;
    }
    find_next_open_tag(trimmed, 0, classify_semd_marker).is_some()
        || trimmed.contains("urn:hl7-org:v3")
}

/// Removes personal/institutional CDA R2 header elements (namespace-aware, fail-closed on
/// unclosed tags) and shifts `effectiveTime` values in a single scan.
/// Returns `(rewritten_xml, stripped_elements, shifted_times)`.
pub fn strip_semd_headers_and_times(
    raw_xml: &str,
    anchor: TimelineAnchor,
) -> Result<(String, usize, usize), MedicalError> {
    if !raw_xml.contains('<') {
        return Ok((raw_xml.to_owned(), 0, 0));
    }
    let mut out = String::with_capacity(raw_xml.len());
    let mut stripped = 0usize;
    let mut shifted = 0usize;
    let mut cursor = 0usize;

    while let Some((open, action)) = find_next_open_tag(raw_xml, cursor, classify_semd_action) {
        out.push_str(raw_xml.get(cursor..open.start).unwrap_or(""));
        match action {
            TagAction::Strip => {
                cursor = strip_matched_block(raw_xml, &open)?;
                stripped += 1;
            }
            TagAction::EffectiveTime => {
                let tag_slice = raw_xml.get(open.start..open.tag_end).unwrap_or("");
                shifted += push_shifted_value_attr(&mut out, tag_slice, anchor);
                cursor = open.tag_end;
            }
        }
    }
    out.push_str(raw_xml.get(cursor..).unwrap_or(""));
    Ok((out, stripped, shifted))
}

#[derive(Clone, Copy)]
enum TagAction {
    Strip,
    EffectiveTime,
}

struct OpenTagSpan {
    start: usize,
    name_start: usize,
    name_end: usize,
    tag_end: usize,
    self_closing: bool,
}

fn classify_semd_marker(local: &str) -> Option<()> {
    matches!(local, "ClinicalDocument" | "recordTarget").then_some(())
}

fn classify_semd_action(local: &str) -> Option<TagAction> {
    if local == "effectiveTime" {
        Some(TagAction::EffectiveTime)
    } else if SEMD_STRIP_ELEMENTS.contains(&local) {
        Some(TagAction::Strip)
    } else {
        None
    }
}

fn find_next_open_tag<T>(
    input: &str,
    from: usize,
    classify: fn(&str) -> Option<T>,
) -> Option<(OpenTagSpan, T)> {
    let bytes = input.as_bytes();
    let mut cursor = from;
    while let Some(rel) = input.get(cursor..).and_then(|s| s.find('<')) {
        let start = cursor + rel;
        let name_start = start + 1;
        let first = bytes.get(name_start).copied()?;
        if !is_xml_name_start(first) {
            cursor = name_start;
            continue;
        }
        let mut name_end = name_start + 1;
        while let Some(&b) = bytes.get(name_end) {
            if is_xml_name_char(b) {
                name_end += 1;
            } else {
                break;
            }
        }
        let full_name = input.get(name_start..name_end)?;
        let (_, local) = match full_name.split_once(':') {
            Some((p, l)) => (p, l),
            None => ("", full_name),
        };
        let boundary_ok = matches!(
            bytes.get(name_end).copied(),
            Some(b'>' | b' ' | b'\n' | b'\r' | b'\t' | b'/')
        );
        if boundary_ok && let Some(matched) = classify(local) {
            let rest = input.get(name_end..)?;
            let gt_rel = rest.find('>')?;
            let tag_end = name_end + gt_rel + 1;
            let self_closing = gt_rel > 0 && rest.as_bytes().get(gt_rel - 1) == Some(&b'/');
            let span = OpenTagSpan {
                start,
                name_start,
                name_end,
                tag_end,
                self_closing,
            };
            return Some((span, matched));
        }
        cursor = name_end;
    }
    None
}

fn strip_matched_block(input: &str, open: &OpenTagSpan) -> Result<usize, MedicalError> {
    if open.self_closing {
        return Ok(open.tag_end);
    }
    let qname = input.get(open.name_start..open.name_end).unwrap_or("");
    find_matching_close(input, open.tag_end, qname)
        .ok_or_else(|| MedicalError::MalformedXml(format!("unclosed <{qname}>")))
}

fn find_matching_close(input: &str, after_open: usize, qname: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut depth = 1usize;
    let mut pos = after_open;
    while pos < input.len() {
        let rel = input.get(pos..)?.find('<')?;
        let idx = pos + rel;
        if bytes.get(idx + 1) == Some(&b'/')
            && input.get(idx + 2..).is_some_and(|s| s.starts_with(qname))
        {
            let after = idx + 2 + qname.len();
            if matches!(
                bytes.get(after).copied(),
                Some(b'>' | b' ' | b'\t' | b'\n' | b'\r')
            ) {
                let gt = input.get(after..)?.find('>')?;
                depth -= 1;
                pos = after + gt + 1;
                if depth == 0 {
                    return Some(pos);
                }
                continue;
            }
        } else if input.get(idx + 1..).is_some_and(|s| s.starts_with(qname)) {
            let after = idx + 1 + qname.len();
            if matches!(
                bytes.get(after).copied(),
                Some(b'>' | b' ' | b'\t' | b'\n' | b'\r' | b'/')
            ) {
                let gt = input.get(after..)?.find('>')?;
                let self_closing = gt > 0 && bytes.get(after + gt - 1) == Some(&b'/');
                if !self_closing {
                    depth += 1;
                }
                pos = after + gt + 1;
                continue;
            }
        }
        pos = idx + 1;
    }
    None
}

fn push_shifted_value_attr(out: &mut String, tag: &str, anchor: TimelineAnchor) -> usize {
    if let Some((val_start, val_end, rel_day)) = find_shifted_value_span(tag, anchor) {
        out.push_str(tag.get(..val_start).unwrap_or(""));
        write_marker(out, rel_day);
        out.push_str(tag.get(val_end..).unwrap_or(""));
        return 1;
    }
    out.push_str(tag);
    0
}

struct XmlAttrSpan {
    name_start: usize,
    name_end: usize,
    val_start: usize,
    val_end: usize,
    next_pos: usize,
}

fn find_shifted_value_span(
    tag: &str,
    anchor: TimelineAnchor,
) -> Option<(usize, usize, RelativeDay)> {
    let bytes = tag.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let mut pos = parse_xml_name_end(bytes, 1)?;
    while let Some(attr) = parse_next_xml_attr(tag, bytes, pos) {
        if tag.get(attr.name_start..attr.name_end) == Some("value")
            && let Some(raw_val) = tag.get(attr.val_start..attr.val_end)
            && let Ok(date) = parse_any_date(raw_val)
            && let Ok(rel_day) = anchor.shift(date)
        {
            return Some((attr.val_start, attr.val_end, rel_day));
        }
        pos = attr.next_pos;
    }
    None
}

fn parse_next_xml_attr(tag: &str, bytes: &[u8], from: usize) -> Option<XmlAttrSpan> {
    let name_start = skip_xml_ws(bytes, from);
    if name_start == from {
        return None;
    }
    if matches!(bytes.get(name_start).copied(), None | Some(b'>' | b'/')) {
        return None;
    }
    let name_end = parse_xml_name_end(bytes, name_start)?;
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

fn parse_xml_name_end(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes.get(start).copied().is_some_and(is_xml_name_start) {
        return None;
    }
    let mut end = start + 1;
    while bytes.get(end).copied().is_some_and(is_xml_name_char) {
        end += 1;
    }
    Some(end)
}

fn skip_xml_ws(bytes: &[u8], mut pos: usize) -> usize {
    while bytes.get(pos).copied().is_some_and(is_xml_ws) {
        pos += 1;
    }
    pos
}

fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_xml_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_xml_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
}
