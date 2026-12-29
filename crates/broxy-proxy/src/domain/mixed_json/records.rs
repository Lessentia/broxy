//! Boundary proofs for local transcripts with complete lookahead.

use super::{
    MixedIsolationPlan, MixedSegment, has_closed_boundaries, is_non_json_text_line,
    line_has_json_error, line_has_json_error_depth, scan, split_line_ending,
};

pub(crate) fn plan(text: &str, private_key: &dyn Fn(&str) -> bool) -> Option<MixedIsolationPlan> {
    let mut segments = Vec::new();
    let mut omitted_lines = 0usize;
    let mut has_text = false;
    let mut offset = 0;
    let mut block_start = 0;
    let mut boundary = Boundary::Start;
    while offset < text.len() {
        let input = text.get(offset..)?;
        let line = input.split_inclusive('\n').next()?;
        let (body, line_ending) = split_line_ending(line);
        let len = multiline_end(input, line, private_key)?;
        let end = offset.checked_add(len)?;
        if len == line.len() && line_has_json_error_depth(body, 0, private_key) {
            let block = text.get(block_start..offset)?;
            if !block.is_empty() {
                boundary = boundary.after_block(block)?;
                segments.push(MixedSegment::Kept(block_start..offset));
            } else if boundary == Boundary::Start {
                // Even the first line can have a continuation. Consecutive
                // omissions retain the proof required by the previous one.
                boundary = Boundary::Omitted;
            }
            if !has_closed_boundaries(body) {
                if boundary == Boundary::CodeBlock
                    || !line_has_json_error(body)
                    || !truncated_object(body)
                    || !text
                        .get(end..)?
                        .lines()
                        .next()
                        .is_some_and(independent_record)
                {
                    return None;
                }
                boundary = Boundary::Truncated;
            }
            omitted_lines = omitted_lines.checked_add(1)?;
            segments.push(MixedSegment::Omitted { line_ending });
            block_start = end;
        } else {
            if boundary == Boundary::Truncated && !independent_record(body) {
                return None;
            }
            has_text |= is_non_json_text_line(body);
        }
        offset = end;
    }
    if omitted_lines == 0 || !has_text {
        return None;
    }
    if block_start < offset {
        let block = text.get(block_start..offset)?;
        if scan::has_unbalanced_pem(block) || !boundary.accepts_start(block) {
            return None;
        }
        segments.push(MixedSegment::Kept(block_start..offset));
    }
    Some(MixedIsolationPlan {
        segments,
        omitted_lines,
    })
}

// Return the length of the next physical line or complete multiline record.
// A policy error in a multiline document invalidates the entire plan. Never
// retry its continuation lines individually as ordinary text.
fn multiline_end(input: &str, line: &str, private_key: &dyn Fn(&str) -> bool) -> Option<usize> {
    let Ok(super::JsonFrame::Pending(start)) = super::json_frame(line, false) else {
        return Some(line.len());
    };
    let tail = input.get(start..)?;
    let mut values = serde_json::Deserializer::from_str(tail).into_iter::<&super::RawValue>();
    let Some(Ok(raw)) = values.next() else {
        return Some(line.len());
    };
    let doc = raw.get();
    if line_has_json_error_depth(doc, 0, private_key) {
        return None;
    }
    let end = start.checked_add(doc.len())?;
    let suffix = input.get(end..)?;
    if suffix.is_empty() {
        return Some(end);
    }
    let trailing = suffix.split_inclusive('\n').next()?;
    if !trailing.trim().is_empty() {
        return Some(line.len());
    }
    end.checked_add(trailing.len())
}

// Only a missing outer '}' is recoverable, and only with an independent
// following record. A missing value, open quote or nested container cannot
// pass the same duplicate-aware parser. Never render the repaired object.
fn truncated_object(body: &str) -> bool {
    if body.contains(['\0', '\r', '\n'])
        || body.contains("-----BEGIN")
        || body.contains("-----END")
        || body.contains("{{ref:")
    {
        return false;
    }
    let Some(start) = body.find('{') else {
        return false;
    };
    let (prefix, object) = body.split_at(start);
    if !super::quotes::GapTracker::is_balanced_gap(prefix) || prefix.contains(['"', '\'', '`']) {
        return false;
    }
    let mut probe = object.trim_end().to_owned();
    if probe.ends_with(',') {
        probe.pop();
    }
    probe.push('}');
    super::super::guard_json::parse(probe.as_bytes()).is_ok()
}

// Once a record was cut, verify the entire remaining suffix. A closing
// fragment or bare member even several lines later invalidates the cut.
fn independent_record(body: &str) -> bool {
    if body.starts_with('{') {
        return super::super::guard_json::parse(body.as_bytes()).is_ok();
    }
    let body = match body.split_once(']') {
        Some((_, rest)) if tagged_text(body) => rest.trim_start(),
        Some(_) | None => body,
    };
    body.starts_with(char::is_alphabetic)
        && !body.contains(['{', '}', '[', ']', '"', '\'', '`', '\\', '\0', '\r'])
        && !body.ends_with(',')
        && is_non_json_text_line(body)
}

// Only a recognisable code block may pair a brace across a dropped line.
// Strip just that opener and recheck all earlier JSON and literal contexts.
fn code_block_prefix(block: &str) -> bool {
    let Some(prefix) = block.trim_end().strip_suffix('{') else {
        return false;
    };
    let head = prefix.rsplit('\n').next().map_or("", str::trim);
    (head.ends_with(')')
        || head.ends_with("=>")
        || head.split_whitespace().next_back() == Some("else"))
        && is_non_json_text_line(head)
        && !super::block_ends_with_open_context(prefix)
}

// A bracketed log tag needs a payload and must not be a JSON value.
// Never use the omission marker, a bare array or a member as a witness.
pub(super) fn tagged_text(line: &str) -> bool {
    let Some((tag, rest)) = line.strip_prefix('[').and_then(|tail| tail.split_once(']')) else {
        return false;
    };
    let payload = rest.trim_start();
    if tag.is_empty()
        || payload.is_empty()
        || payload.len() == rest.len()
        || payload.starts_with([',', '}', ']', '"'])
    {
        return false;
    }
    tag.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b))
        && (tag.starts_with(char::is_alphabetic) || tag.contains([':', '/', '-']))
        && !matches!(tag, "NaN" | "Infinity" | "-Infinity")
        && !super::is_only_json_values(tag)
}

#[derive(PartialEq, Eq)]
enum Boundary {
    Start,
    Omitted,
    CodeBlock,
    Truncated,
}

impl Boundary {
    fn accepts_start(&self, block: &str) -> bool {
        let Some(next) = block.lines().map(str::trim).find(|s| !s.is_empty()) else {
            return true;
        };
        match self {
            Self::Start => true,
            Self::CodeBlock if matches!(next, "}" | "+ }" | "- }") => true,
            Self::CodeBlock | Self::Omitted | Self::Truncated => {
                !super::line_starts_with_closing_fragment(next)
            }
        }
    }

    fn after_block(self, block: &str) -> Option<Self> {
        if scan::has_unbalanced_pem(block) || !self.accepts_start(block) {
            return None;
        }
        if super::block_ends_with_open_context(block) {
            return code_block_prefix(block).then_some(Self::CodeBlock);
        }
        match self {
            Self::Truncated => Some(Self::Truncated),
            Self::Start | Self::Omitted | Self::CodeBlock => Some(Self::Omitted),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::plan;

    #[test]
    fn private_multiline_sibling_invalidates_the_plan_before_rendering() {
        let key = "token";
        let bad = format!("{{\"{key}\":NaN}}\n");
        let sibling = "{\n  \"owner bob\": 1\n}\n";
        for input in [
            format!("log\n{bad}{sibling}"),
            format!("log\n{sibling}{bad}"),
        ] {
            assert!(plan(&input, &|_| false).is_some());
            assert!(plan(&input, &|field| field == "owner bob").is_none());
        }
    }
}
