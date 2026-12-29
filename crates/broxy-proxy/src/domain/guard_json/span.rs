//! Single-pass O(N) RFC 8259 JSON span parser without recursive `serde_json` re-parsing.

use crate::ProxyError;
use crate::domain::tool_guard::malformed;
use std::borrow::Cow;
use std::ops::Range;

/// Matches `serde_json`'s default nesting limit of 128 containers.
const MAX_JSON_DEPTH: u8 = 128;

pub(super) struct SpanNode {
    pub(super) span: Range<usize>,
    pub(super) same: bool,
    pub(super) kind: SpanKind,
}

impl SpanNode {
    fn new(span: Range<usize>, kind: SpanKind) -> Self {
        Self {
            span,
            same: false,
            kind,
        }
    }
}

pub(super) enum SpanKind {
    Primitive,
    String { escaped: bool },
    Array(Vec<SpanNode>),
    Object(Vec<SpanEntry>),
}

pub(super) struct SpanEntry {
    pub(super) key_span: Range<usize>,
    pub(super) key_escaped: bool,
    pub(super) value: SpanNode,
}

pub(super) fn parse_spanned(text: &str) -> Result<SpanNode, ProxyError> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    let node = parse_value(bytes, &mut pos, MAX_JSON_DEPTH)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(malformed());
    }
    Ok(node)
}

pub(super) fn decode_key<'a>(text: &'a str, entry: &SpanEntry) -> Result<Cow<'a, str>, ProxyError> {
    let inner = inner_slice(text, &entry.key_span)?;
    if !entry.key_escaped {
        return Ok(Cow::Borrowed(inner));
    }
    Ok(Cow::Owned(decode_escaped_body(inner)?))
}

pub(super) fn string_matches(
    text: &str,
    span: &Range<usize>,
    escaped: bool,
    expected: &str,
) -> Result<bool, ProxyError> {
    let inner = inner_slice(text, span)?;
    if !escaped {
        return Ok(inner == expected);
    }
    Ok(decode_escaped_body(inner)? == expected)
}

fn inner_slice<'a>(text: &'a str, span: &Range<usize>) -> Result<&'a str, ProxyError> {
    let start = span.start.checked_add(1).ok_or_else(malformed)?;
    let end = span.end.checked_sub(1).ok_or_else(malformed)?;
    text.get(start..end).ok_or_else(malformed)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while matches!(bytes.get(*pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        *pos += 1;
    }
}

fn parse_value(bytes: &[u8], pos: &mut usize, depth: u8) -> Result<SpanNode, ProxyError> {
    match bytes.get(*pos) {
        Some(b'{') => parse_object(bytes, pos, depth),
        Some(b'[') => parse_array(bytes, pos, depth),
        Some(b'"') => {
            let (span, escaped) = parse_string(bytes, pos)?;
            Ok(SpanNode::new(span, SpanKind::String { escaped }))
        }
        Some(b't') => parse_literal(bytes, pos, b"true"),
        Some(b'f') => parse_literal(bytes, pos, b"false"),
        Some(b'n') => parse_literal(bytes, pos, b"null"),
        Some(b'-' | b'0'..=b'9') => Ok(SpanNode::new(
            parse_number(bytes, pos)?,
            SpanKind::Primitive,
        )),
        _ => Err(malformed()),
    }
}

fn parse_delimited<T>(
    bytes: &[u8],
    pos: &mut usize,
    depth: u8,
    close: u8,
    mut parse_item: impl FnMut(&[u8], &mut usize, u8) -> Result<T, ProxyError>,
) -> Result<(Range<usize>, Vec<T>), ProxyError> {
    let next_depth = depth.checked_sub(1).ok_or_else(malformed)?;
    if next_depth == 0 {
        return Err(malformed());
    }
    let start = *pos;
    *pos += 1;
    skip_ws(bytes, pos);
    let mut items = Vec::new();
    if bytes.get(*pos) == Some(&close) {
        *pos += 1;
        return Ok((start..*pos, items));
    }
    loop {
        items.push(parse_item(bytes, pos, next_depth)?);
        skip_ws(bytes, pos);
        match bytes.get(*pos) {
            Some(b',') => {
                *pos += 1;
                skip_ws(bytes, pos);
            }
            Some(&b) if b == close => {
                *pos += 1;
                return Ok((start..*pos, items));
            }
            _ => return Err(malformed()),
        }
    }
}

fn parse_object_entry(bytes: &[u8], pos: &mut usize, depth: u8) -> Result<SpanEntry, ProxyError> {
    let (key_span, key_escaped) = parse_string(bytes, pos)?;
    skip_ws(bytes, pos);
    if bytes.get(*pos) != Some(&b':') {
        return Err(malformed());
    }
    *pos += 1;
    skip_ws(bytes, pos);
    let value = parse_value(bytes, pos, depth)?;
    Ok(SpanEntry {
        key_span,
        key_escaped,
        value,
    })
}

fn parse_object(bytes: &[u8], pos: &mut usize, depth: u8) -> Result<SpanNode, ProxyError> {
    let (span, entries) = parse_delimited(bytes, pos, depth, b'}', parse_object_entry)?;
    Ok(SpanNode::new(span, SpanKind::Object(entries)))
}

fn parse_array(bytes: &[u8], pos: &mut usize, depth: u8) -> Result<SpanNode, ProxyError> {
    let (span, items) = parse_delimited(bytes, pos, depth, b']', parse_value)?;
    Ok(SpanNode::new(span, SpanKind::Array(items)))
}

fn parse_string(bytes: &[u8], pos: &mut usize) -> Result<(Range<usize>, bool), ProxyError> {
    let start = *pos;
    if bytes.get(*pos) != Some(&b'"') {
        return Err(malformed());
    }
    *pos += 1;
    let mut escaped = false;
    loop {
        let &b = bytes.get(*pos).ok_or_else(malformed)?;
        match b {
            b'"' => {
                *pos += 1;
                return Ok((start..*pos, escaped));
            }
            b'\\' => {
                escaped = true;
                *pos += 1;
                let _decoded = decode_escape(bytes, pos)?;
            }
            0x00..=0x1f => return Err(malformed()),
            _ => *pos += 1,
        }
    }
}

fn parse_literal(bytes: &[u8], pos: &mut usize, expected: &[u8]) -> Result<SpanNode, ProxyError> {
    let start = *pos;
    let end = start.checked_add(expected.len()).ok_or_else(malformed)?;
    if bytes.get(start..end) != Some(expected) {
        return Err(malformed());
    }
    *pos = end;
    Ok(SpanNode::new(start..end, SpanKind::Primitive))
}

fn consume_digits(bytes: &[u8], pos: &mut usize) -> Result<(), ProxyError> {
    if !bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
        return Err(malformed());
    }
    while bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
        *pos += 1;
    }
    Ok(())
}

fn parse_number(bytes: &[u8], pos: &mut usize) -> Result<Range<usize>, ProxyError> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    match bytes.get(*pos) {
        Some(b'0') => {
            *pos += 1;
            if bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
                return Err(malformed());
            }
        }
        Some(b'1'..=b'9') => consume_digits(bytes, pos)?,
        _ => return Err(malformed()),
    }
    if bytes.get(*pos) == Some(&b'.') {
        *pos += 1;
        consume_digits(bytes, pos)?;
    }
    if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
        *pos += 1;
        if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        consume_digits(bytes, pos)?;
    }
    Ok(start..*pos)
}

fn hex_digit(b: u8) -> Result<u16, ProxyError> {
    match b {
        b'0'..=b'9' => Ok(u16::from(b - b'0')),
        b'a'..=b'f' => Ok(u16::from(b - b'a') + 10),
        b'A'..=b'F' => Ok(u16::from(b - b'A') + 10),
        _ => Err(malformed()),
    }
}

fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, ProxyError> {
    let end = pos.checked_add(4).ok_or_else(malformed)?;
    let slice = bytes.get(*pos..end).ok_or_else(malformed)?;
    let mut acc = 0u16;
    for &b in slice {
        acc = (acc << 4) | hex_digit(b)?;
    }
    *pos = end;
    Ok(acc)
}

fn decode_unicode_escape(bytes: &[u8], pos: &mut usize) -> Result<char, ProxyError> {
    let unit = parse_hex4(bytes, pos)?;
    if (0xD800..=0xDBFF).contains(&unit) {
        let sep_end = pos.checked_add(2).ok_or_else(malformed)?;
        if bytes.get(*pos..sep_end) != Some(b"\\u") {
            return Err(malformed());
        }
        *pos = sep_end;
        let low = parse_hex4(bytes, pos)?;
        if !(0xDC00..=0xDFFF).contains(&low) {
            return Err(malformed());
        }
        let code = 0x1_0000u32 + (u32::from(unit - 0xD800) << 10) + u32::from(low - 0xDC00);
        char::from_u32(code).ok_or_else(malformed)
    } else if (0xDC00..=0xDFFF).contains(&unit) {
        Err(malformed())
    } else {
        char::from_u32(u32::from(unit)).ok_or_else(malformed)
    }
}

fn decode_escape(bytes: &[u8], pos: &mut usize) -> Result<char, ProxyError> {
    let &tag = bytes.get(*pos).ok_or_else(malformed)?;
    *pos = pos.checked_add(1).ok_or_else(malformed)?;
    match tag {
        b'"' => Ok('"'),
        b'\\' => Ok('\\'),
        b'/' => Ok('/'),
        b'b' => Ok('\u{0008}'),
        b'f' => Ok('\u{000C}'),
        b'n' => Ok('\n'),
        b'r' => Ok('\r'),
        b't' => Ok('\t'),
        b'u' => decode_unicode_escape(bytes, pos),
        _ => Err(malformed()),
    }
}

fn decode_escaped_body(inner: &str) -> Result<String, ProxyError> {
    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut pos = 0usize;
    while let Some(rest) = inner.get(pos..) {
        let Some(rel) = rest.find('\\') else {
            out.push_str(rest);
            break;
        };
        out.push_str(rest.get(..rel).ok_or_else(malformed)?);
        pos = pos
            .checked_add(rel)
            .and_then(|p| p.checked_add(1))
            .ok_or_else(malformed)?;
        out.push(decode_escape(bytes, &mut pos)?);
    }
    Ok(out)
}
