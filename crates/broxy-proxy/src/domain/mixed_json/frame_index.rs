//! O(N) bracket-matching DP and private-field index for `json_frame`.
//!
//! Built lazily only when direct scanning exceeds a small byte budget, so ordinary log lines
//! incur zero heap allocations while adversarial inputs like `"[x".repeat(2000)` stay O(N).

use crate::domain::json_walk::is_sensitive_field;

/// Sentinel encoding `None` in the backward DP table without widening elements.
const NO_CLOSER: usize = usize::MAX;

/// Precomputed linear-time query tables over a single `text` slice.
pub(super) struct FrameIndex {
    /// For each byte index `i` in `0..=text.len()`, the byte index of the first unmatched
    /// closing bracket (`}` or `]`) reached from `i` starting outside strings with an empty
    /// bracket stack, or `NO_CLOSER` on EOF, unclosed string, or internal bracket mismatch.
    dp: Vec<usize>,
    /// Sorted byte offsets of every `:` in `text`.
    colons: Vec<usize>,
    /// Sorted `(open_quote_pos, colon_pos)` pairs for every `:` whose immediately preceding
    /// double-quoted key is a sensitive or identity field. Both coordinates are strictly increasing.
    private_before_colon: Vec<(usize, usize)>,
    /// Whether the trailing segment after the last `:` in `text` ends with a private `"key"`.
    trailing_private: bool,
}

impl FrameIndex {
    pub(super) fn new(text: &str) -> Self {
        let dp = build_bracket_dp(text.as_bytes());
        let (colons, private_before_colon, trailing_private) = build_private_index(text);
        Self {
            dp,
            colons,
            private_before_colon,
            trailing_private,
        }
    }

    /// Exact O(1) equivalent of `strict_balanced_json_end(&text[start..])`.
    pub(super) fn balanced_end(&self, text: &str, start: usize) -> Option<usize> {
        let bytes = text.as_bytes();
        let want = match bytes.get(start).copied()? {
            b'{' => b'}',
            b'[' => b']',
            _ => return None,
        };
        let close_pos = self.dp.get(start.checked_add(1)?).copied()?;
        if close_pos == NO_CLOSER || bytes.get(close_pos) != Some(&want) {
            return None;
        }
        close_pos.checked_add(1)?.checked_sub(start)
    }

    /// Exact O(log N) equivalent of `inspect.contains(':') && private_fragment(inspect)`
    /// for `inspect = &text[start..end]`.
    pub(super) fn has_private_fragment(&self, text: &str, start: usize, end: usize) -> bool {
        let first_idx = self.colons.partition_point(|&c| c < start);
        let Some(&first_colon) = self.colons.get(first_idx) else {
            return false;
        };
        if first_colon >= end {
            return false;
        }
        let hit_idx = self
            .private_before_colon
            .partition_point(|&(open_q, _)| open_q < start);
        if self
            .private_before_colon
            .get(hit_idx)
            .is_some_and(|&(_, colon)| colon < end)
        {
            return true;
        }
        if end == text.len() {
            return self.trailing_private;
        }
        let after_end = self.colons.partition_point(|&c| c < end);
        let Some(&last_colon) = after_end
            .checked_sub(1)
            .and_then(|idx| self.colons.get(idx))
        else {
            return false;
        };
        let Some(tail_part) = last_colon.checked_add(1).and_then(|s| text.get(s..end)) else {
            return false;
        };
        private_part_open_quote(tail_part).is_some()
    }
}

fn build_bracket_dp(bytes: &[u8]) -> Vec<usize> {
    let n = bytes.len();
    let mut dp = vec![NO_CLOSER; n.saturating_add(1)];
    let mut next_unescaped_quote: Option<usize> = None;

    for i in (0..n).rev() {
        let Some(&b) = bytes.get(i) else {
            continue;
        };
        let val = match b {
            b'"' => {
                let res = next_unescaped_quote
                    .and_then(|u| u.checked_add(1))
                    .and_then(|after| dp.get(after).copied())
                    .unwrap_or(NO_CLOSER);
                if has_even_preceding_backslashes(bytes, i) {
                    next_unescaped_quote = Some(i);
                }
                res
            }
            b'}' | b']' => i,
            b'{' | b'[' => {
                let want = if b == b'{' { b'}' } else { b']' };
                let inner = dp.get(i + 1).copied().unwrap_or(NO_CLOSER);
                if inner != NO_CLOSER && bytes.get(inner) == Some(&want) {
                    dp.get(inner + 1).copied().unwrap_or(NO_CLOSER)
                } else {
                    NO_CLOSER
                }
            }
            _ => dp.get(i + 1).copied().unwrap_or(NO_CLOSER),
        };
        if let Some(slot) = dp.get_mut(i) {
            *slot = val;
        }
    }
    dp
}

fn has_even_preceding_backslashes(bytes: &[u8], pos: usize) -> bool {
    let mut cursor = pos;
    while let Some(prev) = cursor.checked_sub(1) {
        if bytes.get(prev) == Some(&b'\\') {
            cursor = prev;
        } else {
            break;
        }
    }
    (pos - cursor).is_multiple_of(2)
}

fn build_private_index(text: &str) -> (Vec<usize>, Vec<(usize, usize)>, bool) {
    let mut colons = Vec::new();
    let mut private_before_colon = Vec::new();
    let mut seg_start = 0usize;
    for (colon_pos, _) in text.match_indices(':') {
        colons.push(colon_pos);
        if let Some(part) = text.get(seg_start..colon_pos)
            && let Some(rel_open) = private_part_open_quote(part)
        {
            private_before_colon.push((seg_start + rel_open, colon_pos));
        }
        seg_start = colon_pos + 1;
    }
    let trailing_private = !colons.is_empty()
        && text
            .get(seg_start..)
            .is_some_and(|part| private_part_open_quote(part).is_some());
    (colons, private_before_colon, trailing_private)
}

/// Checks one `:`-delimited segment and returns the relative byte offset of the opening `"`
/// when the segment ends with a double-quoted sensitive or identity key name.
pub(super) fn private_part_open_quote(part: &str) -> Option<usize> {
    let head = part.trim_end().strip_suffix('"')?;
    let (before, raw) = head.rsplit_once('"')?;
    let key = if raw.contains('\\') {
        serde_json::from_str::<String>(&format!("\"{raw}\"")).ok()
    } else {
        None
    };
    let name = key.as_deref().unwrap_or(raw);
    let matched =
        is_sensitive_field(name) || broxy_scanner::domain::fingerprint::identity_key(name);
    matched.then_some(before.len())
}
