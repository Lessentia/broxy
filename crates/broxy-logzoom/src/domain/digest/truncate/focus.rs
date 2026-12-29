//! Preserve distinguishing evidence within the existing per-row byte limit.

use super::{MAX_TAIL_SCAN_HALF, slice_around_anchor, truncate_error_head};

fn visible_difference(line: &str, value: &str, shared: usize, limit: usize) -> bool {
    line.len() <= limit
        || line.len() - value.len() + shared < super::safe_prefix_cut(line, limit.saturating_sub(3))
}

/// Reuse the headline allowance for a late result cluster. A real cause
/// window takes precedence at the call site. Do not project or infer values.
pub(in super::super) fn metric_head(line: &str, cut: usize, limit: usize) -> Option<String> {
    if line.len() <= limit || limit < 128 {
        return None;
    }
    let scan = line.floor_char_boundary(
        cut.saturating_sub(32)
            .max(line.len().saturating_sub(MAX_TAIL_SCAN_HALF)),
    );
    let tail = line.get(scan..)?;
    let anchor = [
        "exit_code=",
        "\"exit_code\":",
        "failed=",
        "\"failed\":",
        "passed=",
        "\"passed\":",
    ]
    .iter()
    .filter_map(|key| {
        tail.match_indices(key).find_map(|(pos, _)| {
            let start = scan + pos;
            let left = line.get(..start)?.chars().next_back()?;
            let right = line.get(start + key.len()..)?.trim_start();
            let boundary = left.is_whitespace() || matches!(left, ',' | ';' | '{' | '|');
            let magnitude = right.strip_prefix('-').map_or(right, |s| s);
            let digits = magnitude.bytes().take_while(u8::is_ascii_digit).count();
            let end = line.len() - magnitude.len() + digits;
            (boundary && digits > 0 && end > cut).then_some(start)
        })
    })
    .min()?;
    let window = slice_around_anchor(line, anchor, limit / 2)?;
    let (prefix, _) = truncate_error_head(line, limit.checked_sub(window.len() + 1)?);
    Some(format!("{prefix} {window}"))
}

/// Compare only adjacent sides in the same already validated diagnostic block.
/// Offsets are bytes, and the existing window helper snaps both cuts safely.
pub(in super::super) fn comparison_row(
    rows: &[&str],
    index: usize,
    limit: usize,
) -> Option<String> {
    let line = rows.get(index)?.trim_end_matches('\r');
    if line.len() <= limit || limit < 64 {
        return None;
    }
    let (label, other, other_label) = match line.trim_start().split_once(':')?.0 {
        "left" => ("left:", index + 1, "right:"),
        "right" => ("right:", index.checked_sub(1)?, "left:"),
        "Expected" => ("Expected:", index + 1, "Received:"),
        "Received" => ("Received:", index.checked_sub(1)?, "Expected:"),
        _ => return None,
    };
    let value = line.trim_start().strip_prefix(label)?.trim_start();
    let peer_line = rows.get(other)?.trim_end_matches('\r');
    let peer = peer_line
        .trim_start()
        .strip_prefix(other_label)?
        .trim_start();
    let shared = value
        .bytes()
        .zip(peer.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let start = line.len() - value.len();
    let diff = start + shared;
    // A nominally visible byte may be inside an omitted handle or code
    // point. Both rows must show the difference, even with unequal labels.
    if value == peer
        || start > limit / 3
        || (visible_difference(line, value, shared, limit)
            && visible_difference(peer_line, peer, shared, limit))
    {
        return None;
    }
    let anchor = line.floor_char_boundary(diff.min(line.len() - 1));
    let window = slice_around_anchor(line, anchor, limit - start - 4)?;
    Some(format!("{}... {window}", line.get(..start)?))
}
