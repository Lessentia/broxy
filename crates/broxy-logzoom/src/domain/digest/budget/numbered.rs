//! Represent an entire series only when every line follows the same numbered pattern.
use super::super::super::window::LINE_CLIPPED_MARKER;
use super::{AgentSpec, BlockPlan, ErrorBlock, LineMap, LineTier, Retrieval};

pub(super) fn summary(
    spec: &AgentSpec,
    map: &LineMap,
    lines: &[&str],
    errors: &[ErrorBlock],
) -> Option<String> {
    if matches!(spec.retrieval, Retrieval::Limited) || spec.has_stderr {
        return None;
    }
    let span = series_span(spec, lines, errors)?;
    let limit = spec.config.max_line_chars;
    let mut body = String::from("[ERRORS]\n");
    endpoint(errors.first()?, map, lines, limit, &mut body)?;
    let count = errors.len() - 2;
    let from = span + 1;
    let to = lines.len() - span;
    body.push_str(&format!(
        "... (+{count} omitted error blocks, L{from}..{to}) \
         numbered sequence (each changing run of digits increases by 1 per block)\n"
    ));
    endpoint(errors.last()?, map, lines, limit, &mut body)?;
    (body.len().saturating_add(spec.index_at) <= spec.budget).then_some(body)
}

fn matches_line(first: &str, last: &str, line: &str, offset: usize) -> bool {
    let same_kind = |a: &u8, b: &u8| a.is_ascii_digit() == b.is_ascii_digit();
    let mut end = last.as_bytes().chunk_by(same_kind);
    let mut current = line.as_bytes().chunk_by(same_kind);
    for start in first.as_bytes().chunk_by(same_kind) {
        let (Some(stop), Some(value)) = (end.next(), current.next()) else {
            return false;
        };
        if start == stop {
            if start != value {
                return false;
            }
            continue;
        }
        let Some(expected) = std::str::from_utf8(start)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .and_then(|n| n.checked_add(offset))
        else {
            return false;
        };
        if format!("{expected:0width$}", width = start.len()).as_bytes() != value {
            return false;
        }
    }
    end.next().is_none() && current.next().is_none()
}

fn series_span(spec: &AgentSpec, lines: &[&str], errors: &[ErrorBlock]) -> Option<usize> {
    if errors.len() < 3 || !lines.len().is_multiple_of(errors.len()) {
        return None;
    }
    let span = lines.len() / errors.len();
    let first = errors.first()?;
    let start = lines.get(..span)?;
    let end = lines.get(lines.len().checked_sub(span)?..)?;
    if span == 0 || first.rows.start >= span {
        return None;
    }

    // Do not replace a report that can already show every diagnostic head.
    let mut head_bytes = 0usize;
    for (i, (rows, block)) in lines.chunks_exact(span).zip(errors).enumerate() {
        let base = i * span;
        if block.count != 1
            || block.kind != first.kind
            || block.family != first.family
            || block.priority != first.priority
            || block.rows.start != base + first.rows.start
            || block.rows.end != base + span
            || !block.before.iter().copied().eq(base..block.rows.start)
        {
            return None;
        }
        head_bytes += rows.get(first.rows.start)?.len();
        for ((line, a), b) in rows.iter().zip(start).zip(end) {
            if line.len() > spec.config.max_line_chars
                || line.trim().is_empty()
                || line.contains(LINE_CLIPPED_MARKER)
                || !matches_line(a, b, line, i)
            {
                return None;
            }
        }
    }
    (head_bytes > spec.budget).then_some(span)
}

fn endpoint(
    block: &ErrorBlock,
    map: &LineMap,
    lines: &[&str],
    limit: usize,
    body: &mut String,
) -> Option<()> {
    let mut plan = BlockPlan::from_block(block, map, lines, limit)?;
    for tier in [
        LineTier::Decisive,
        LineTier::Proof,
        LineTier::Context,
        LineTier::Boilerplate,
    ] {
        plan.select_tier(tier);
    }
    plan.render(map, body);
    Some(())
}
