//! Reject ambiguous object members (including escaped aliases) before checking tool arguments.
//! When removing a call, copy every unchanged sibling directly from the provider's JSON.
use super::json_node::{JsonNode, JsonObject, UniqueJson};
use super::tool_guard::malformed;
use crate::ProxyError;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

mod span;
#[cfg(test)]
mod tests;

use span::{SpanEntry, SpanKind, SpanNode};

pub(crate) fn parse(bytes: &[u8]) -> Result<JsonNode, ProxyError> {
    serde_json::from_slice::<UniqueJson>(bytes)
        .map(|c| c.0)
        .map_err(|_| malformed())
}

fn encode(out: &mut Vec<u8>, value: &impl serde::Serialize) -> Result<(), ProxyError> {
    serde_json::to_writer(out, value).map_err(|_| malformed())
}

pub(super) fn rewrite(bytes: &[u8], after: &JsonNode) -> Result<Vec<u8>, ProxyError> {
    let before: JsonNode = serde_json::from_slice(bytes).map_err(|_| malformed())?;
    let text = std::str::from_utf8(bytes).map_err(|_| malformed())?;
    let mut root = span::parse_spanned(text)?;
    mark_unchanged(text, &mut root, &before, after)?;
    let mut out = Vec::with_capacity(bytes.len());
    emit_overlay(bytes, text, &root, &before, after, &mut out)?;
    Ok(out)
}

fn index_entries<'a>(
    text: &'a str,
    entries: &[SpanEntry],
) -> Result<BTreeMap<Cow<'a, str>, usize>, ProxyError> {
    let mut map = BTreeMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        let key = span::decode_key(text, entry)?;
        map.insert(key, idx);
    }
    Ok(map)
}

fn mark_object(
    text: &str,
    entries: &mut [SpanEntry],
    old: &JsonObject,
    new: &JsonObject,
) -> Result<bool, ProxyError> {
    if old.is_empty() || new.is_empty() {
        return Ok(old.is_empty() && new.is_empty());
    }
    let fields = index_entries(text, entries)?;
    let mut all_same = old.len() == new.len();
    for (key, new_val) in new {
        if let Some(old_val) = old.get(key)
            && let Some(&idx) = fields.get(key.as_str())
            && let Some(entry) = entries.get_mut(idx)
        {
            all_same &= mark_unchanged(text, &mut entry.value, old_val, new_val)?;
        } else {
            all_same = false;
        }
    }
    Ok(all_same)
}

fn mark_array(
    text: &str,
    elements: &mut [SpanNode],
    old: &[JsonNode],
    new: &[JsonNode],
) -> Result<bool, ProxyError> {
    if elements.len() != old.len() {
        return Err(malformed());
    }
    if old.len() > new.len() {
        return Ok(false);
    }
    let mut all_same = old.len() == new.len();
    for ((elem_span, old_val), new_val) in elements.iter_mut().zip(old.iter()).zip(new.iter()) {
        all_same &= mark_unchanged(text, elem_span, old_val, new_val)?;
    }
    Ok(all_same)
}

fn mark_unchanged(
    text: &str,
    node: &mut SpanNode,
    before: &JsonNode,
    after: &JsonNode,
) -> Result<bool, ProxyError> {
    let same = match &mut node.kind {
        SpanKind::Object(entries) => {
            if let (Some(old), Some(new)) = (before.as_object(), after.as_object()) {
                mark_object(text, entries, old, new)?
            } else {
                false
            }
        }
        SpanKind::Array(elements) => {
            if let (Some(old), Some(new)) = (before.as_array(), after.as_array()) {
                mark_array(text, elements, old, new)?
            } else {
                false
            }
        }
        SpanKind::Primitive | SpanKind::String { .. } => before == after,
    };
    node.same = same;
    Ok(same)
}

// Arrays either keep their positions or lose blocked Chat tool calls, an ordered subsequence.
fn emit_overlay(
    bytes: &[u8],
    text: &str,
    node: &SpanNode,
    before: &JsonNode,
    after: &JsonNode,
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    if node.same {
        out.extend_from_slice(bytes.get(node.span.clone()).ok_or_else(malformed)?);
        return Ok(());
    }
    match &node.kind {
        SpanKind::Object(entries) => {
            if let (Some(old), Some(new)) = (before.as_object(), after.as_object()) {
                return emit_object(bytes, text, entries, old, new, out);
            }
        }
        SpanKind::Array(elements) => {
            if let (Some(old), Some(new)) = (before.as_array(), after.as_array()) {
                return emit_array(bytes, text, elements, old, new, out);
            }
        }
        SpanKind::Primitive | SpanKind::String { .. } => {}
    }
    encode(out, after)
}

fn emit_object(
    bytes: &[u8],
    text: &str,
    entries: &[SpanEntry],
    old: &JsonObject,
    new: &JsonObject,
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    let fields = index_entries(text, entries)?;
    out.push(b'{');
    for (i, (key, v)) in new.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        encode(out, key)?;
        out.push(b':');
        if let Some(prior) = old.get(key)
            && let Some(&idx) = fields.get(key.as_str())
            && let Some(entry) = entries.get(idx)
        {
            emit_overlay(bytes, text, &entry.value, prior, v, out)?;
        } else {
            encode(out, v)?;
        }
    }
    out.push(b'}');
    Ok(())
}

fn emit_array(
    bytes: &[u8],
    text: &str,
    elements: &[SpanNode],
    old: &[JsonNode],
    new: &[JsonNode],
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    if elements.len() != old.len() {
        return Err(malformed());
    }
    let mut source = old.iter().zip(elements.iter());
    out.push(b'[');
    for (i, v) in new.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        if old.len() <= new.len() {
            if let Some((prior, child)) = source.next() {
                emit_overlay(bytes, text, child, prior, v, out)?;
            } else {
                encode(out, v)?;
            }
        } else if let Some((_, child)) = source.find(|(prior, _)| *prior == v) {
            out.extend_from_slice(bytes.get(child.span.clone()).ok_or_else(malformed)?);
        } else {
            return Err(malformed());
        }
    }
    out.push(b']');
    Ok(())
}

// Only single-value substitutions are permitted on this path. Keep the original
// bytes between edits so a numbered log can still be searched and sliced.
pub(super) fn scalars(bytes: &[u8], after: &JsonNode) -> Result<Vec<u8>, ProxyError> {
    let text = std::str::from_utf8(bytes).map_err(|_| malformed())?;
    let root = span::parse_spanned(text)?;
    let mut out = Vec::with_capacity(bytes.len());
    let mut cursor = 0usize;
    visit_strings(bytes, text, &root, after, &mut cursor, &mut out)?;
    out.extend_from_slice(bytes.get(cursor..).ok_or_else(malformed)?);
    Ok(out)
}

fn visit_strings(
    bytes: &[u8],
    text: &str,
    node: &SpanNode,
    after: &JsonNode,
    cursor: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    match after {
        JsonNode::Object(map) => {
            let SpanKind::Object(entries) = &node.kind else {
                return Err(malformed());
            };
            let mut seen = (entries.len() > 1).then(BTreeSet::new);
            for entry in entries {
                let key = span::decode_key(text, entry)?;
                let key_name: &str = &key;
                let target = map.get(key_name).ok_or_else(malformed)?;
                if let Some(keys) = &mut seen
                    && !keys.insert(key)
                {
                    return Err(malformed());
                }
                visit_strings(bytes, text, &entry.value, target, cursor, out)?;
            }
        }
        JsonNode::Array(items) => {
            let SpanKind::Array(elements) = &node.kind else {
                return Err(malformed());
            };
            if elements.len() != items.len() {
                return Err(malformed());
            }
            for (child, item) in elements.iter().zip(items) {
                visit_strings(bytes, text, child, item, cursor, out)?;
            }
        }
        JsonNode::String(value) => {
            if let SpanKind::String { escaped } = node.kind
                && span::string_matches(text, &node.span, escaped, value)?
            {
                return Ok(());
            }
            out.extend_from_slice(bytes.get(*cursor..node.span.start).ok_or_else(malformed)?);
            encode(out, value)?;
            *cursor = node.span.end;
        }
        JsonNode::Number(_) | JsonNode::Null | JsonNode::Bool(_) => {}
    }
    Ok(())
}
