//! Namespace-aware structural SEMD (HL7 CDA R2) XML header stripping and time shifting.

mod attr;
mod entity;
mod lexer;

use self::attr::find_shifted_value_span;
use self::lexer::{Lexer, Tag, TagKind};
use super::error::MedicalError;
use super::timeline::TimelineAnchor;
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

/// Recognizes CDA element names and HL7 namespaces on document tags.
/// On malformed markup, route possible SEMD to the scrubber for rejection.
#[must_use]
pub fn looks_like_semd_xml(raw: &str) -> bool {
    let xml = raw.trim_start();
    if !xml.starts_with('<') {
        return false;
    }
    let mut lexer = Lexer::default();
    loop {
        let (tag, local) = match next_open(&mut lexer, xml) {
            Ok(Some(open)) => open,
            Ok(None) => return false,
            Err(error) => {
                return matches!(error, MedicalError::MalformedXml(_)) && has_semd_marker(xml);
            }
        };
        if matches!(local, "ClinicalDocument" | "recordTarget")
            || xml.get(tag.start..tag.end).is_some_and(attr::declares_hl7)
        {
            return true;
        }
    }
}

/// On a lexer error, look for complete opening names even inside broken markup.
fn has_semd_marker(xml: &str) -> bool {
    xml.contains("urn:hl7-org:v3")
        || xml
            .match_indices('<')
            .filter_map(|(pos, _)| marker_local_name(xml, pos + 1))
            .any(|local| {
                matches!(local, "ClinicalDocument" | "patient")
                    || SEMD_STRIP_ELEMENTS.contains(&local)
            })
}

fn marker_local_name(xml: &str, start: usize) -> Option<&str> {
    let end = attr::parse_xml_name_end(xml, start)?;
    if let Some(&byte) = xml.as_bytes().get(end)
        && !attr::is_xml_ws(byte)
        && !matches!(byte, b'>' | b'/' | b'<')
    {
        return None;
    }
    let name = xml.get(start..end)?;
    match name.split_once(':') {
        Some(("", _)) => None,
        Some((_, local)) => Some(local),
        None => Some(name),
    }
}

/// Removes personal/institutional CDA R2 headers and shifts times outside them.
/// Incomplete protected blocks and dates with invalid suffixes are errors.
/// Returns (rewritten XML, stripped elements, shifted times).
pub fn strip_semd_headers_and_times(
    raw_xml: &str,
    anchor: TimelineAnchor,
) -> Result<(String, usize, usize), MedicalError> {
    let mut out = String::with_capacity(raw_xml.len());
    let mut lexer = Lexer::default();
    let mut stripped = 0usize;
    let mut shifted = 0usize;
    let mut cursor = 0usize;

    while let Some((tag, local)) = next_open(&mut lexer, raw_xml)? {
        if SEMD_STRIP_ELEMENTS.contains(&local) {
            out.push_str(span(raw_xml, cursor, tag.start)?);
            cursor = strip_matched_block(raw_xml, &mut lexer, tag)?;
            stripped += 1;
        } else if tag.kind != TagKind::Incomplete
            && matches!(
                local,
                "effectiveTime" | "birthTime" | "time" | "deceasedTime" | "availabilityTime"
            )
        {
            let opening = span(raw_xml, tag.start, tag.end)?;
            if let Some((start, end, day)) = find_shifted_value_span(opening, anchor)? {
                out.push_str(span(raw_xml, cursor, tag.start + start)?);
                write_marker(&mut out, day);
                cursor = tag.start + end;
                shifted += 1;
            }
        }
    }
    out.push_str(span(raw_xml, cursor, raw_xml.len())?);
    Ok((out, stripped, shifted))
}

fn span(xml: &str, start: usize, end: usize) -> Result<&str, MedicalError> {
    xml.get(start..end)
        .ok_or_else(|| MedicalError::MalformedXml("invalid XML span".into()))
}

fn next_open<'a>(lexer: &mut Lexer, xml: &'a str) -> Result<Option<(Tag, &'a str)>, MedicalError> {
    while let Some(tag) = lexer.next(xml)? {
        if tag.kind == TagKind::Close {
            continue;
        }
        let full_name = tag.qualified_name(xml)?;
        let (_, local) = match full_name.split_once(':') {
            Some((p, l)) => (p, l),
            None => ("", full_name),
        };
        return Ok(Some((tag, local)));
    }
    Ok(None)
}

fn strip_matched_block(xml: &str, lexer: &mut Lexer, open: Tag) -> Result<usize, MedicalError> {
    if open.kind == TagKind::Empty {
        return Ok(open.end);
    }
    let qname = open.qualified_name(xml)?;
    let unclosed = || MedicalError::MalformedXml(format!("unclosed <{qname}>"));
    if open.kind != TagKind::Open {
        return Err(unclosed());
    }
    let mut open_names = vec![qname];
    while let Some(inner) = lexer.next(xml)? {
        let name = inner.qualified_name(xml)?;
        match inner.kind {
            TagKind::Open => open_names.push(name),
            TagKind::Empty => {}
            TagKind::Incomplete => return Err(unclosed()),
            TagKind::Close => {
                if open_names.pop() != Some(name) {
                    return Err(MedicalError::MalformedXml("mismatched closing tag".into()));
                }
                if open_names.is_empty() {
                    return Ok(inner.end);
                }
            }
        }
    }
    Err(unclosed())
}
