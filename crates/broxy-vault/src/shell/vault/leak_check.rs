//! Anti-oracle, zero-copy exact leak detection directly over page-locked vault buffers.
//! Secret bytes never leave [`crate::shell::mlock::MlockedBuffer`] and are never copied to unzeroized heap structures.

use super::Vault;
use super::leak_index::LeakPrefixIndex;
use std::collections::BTreeSet;

/// Minimum byte length of a vaulted secret eligible for exact leak matching.
/// Prevents both false positives on short words and brute-force oracle probes.
pub const MIN_VAULT_CHECK_SECRET_LEN: usize = 12;

/// Maximum distinct matching line coordinates returned per leak check request.
pub const MAX_VAULT_LEAK_LINES: usize = 64;

/// Minimum live tainted entry count to engage the salted 12-byte prefix index.
const INDEX_THRESHOLD: usize = 4;

impl Vault {
    /// Returns the vault's namespace identifier (0 for legacy, non-zero for scoped sessions).
    #[must_use]
    pub fn namespace_id(&self) -> u32 {
        self.namespace.map_or(0, std::num::NonZeroU32::get)
    }

    /// Returns the vault's current burn/reseed generation counter.
    #[must_use]
    pub const fn generation(&self) -> u16 {
        self.generation
    }

    /// Returns the first [`MAX_VAULT_LEAK_LINES`] distinct 1-based line numbers in `text`
    /// containing an exact, whole-token occurrence of any live,
    /// unexpired tainted vault entry (`>= 12` bytes).
    ///
    /// Never returns secret bytes, matched lengths, or handle IDs.
    pub fn detect_tainted_leak_lines(&mut self, text: &str, now_ms: u64) -> Vec<usize> {
        self.evict_expired(now_ms);
        let hay = text.as_bytes();
        if self.tainted_count == 0 || hay.len() < MIN_VAULT_CHECK_SECRET_LEN {
            return Vec::new();
        }
        if self.tainted_count < INDEX_THRESHOLD {
            return self.detect_tainted_leaks_linear(hay);
        }
        self.ensure_leak_index();
        self.detect_tainted_leaks_indexed(hay)
    }

    fn detect_tainted_leaks_linear(&self, hay: &[u8]) -> Vec<usize> {
        let mut line_starts: Option<Vec<usize>> = None;
        let mut matched_lines = BTreeSet::new();
        for entry in self.entries.values() {
            if !entry.handle.is_tainted() {
                continue;
            }
            let needle = entry.buffer.as_bytes();
            if needle.len() < MIN_VAULT_CHECK_SECRET_LEN || needle.len() > hay.len() {
                continue;
            }
            // HashMap iteration is unordered. Merge each needle's first 64 lines
            // before applying the global limit, just like the text-ordered index.
            let mut lines = BTreeSet::new();
            record_whole_token_matches(hay, needle, &mut line_starts, &mut lines);
            matched_lines.extend(lines);
        }
        matched_lines
            .into_iter()
            .take(MAX_VAULT_LEAK_LINES)
            .collect()
    }

    fn ensure_leak_index(&mut self) {
        if self.leak_index.is_some() {
            return;
        }
        let mut index = Box::new(LeakPrefixIndex::new(&self.salt, self.generation));
        for (key, entry) in &self.entries {
            if entry.handle.is_tainted() {
                index.insert(key, entry.buffer.as_bytes());
            }
        }
        self.leak_index = Some(index);
    }

    fn detect_tainted_leaks_indexed(&self, hay: &[u8]) -> Vec<usize> {
        let Some(index) = self.leak_index.as_deref() else {
            return Vec::new();
        };
        if index.is_empty() {
            return Vec::new();
        }
        let Some(last_start) = hay.len().checked_sub(MIN_VAULT_CHECK_SECRET_LEN) else {
            return Vec::new();
        };
        let mut line_starts: Option<Vec<usize>> = None;
        let mut matched_lines = BTreeSet::new();
        for start in 0..=last_start {
            if matched_lines.len() >= MAX_VAULT_LEAK_LINES {
                break;
            }
            if !is_left_boundary(hay, start) {
                continue;
            }
            let Some(window) = hay
                .get(start..)
                .and_then(<[u8]>::first_chunk::<MIN_VAULT_CHECK_SECRET_LEN>)
            else {
                break;
            };
            let Some(candidates) = index.candidates_for(window) else {
                continue;
            };
            self.match_bucket_at(hay, start, candidates, &mut line_starts, &mut matched_lines);
        }
        matched_lines.into_iter().collect()
    }

    fn match_bucket_at(
        &self,
        hay: &[u8],
        start: usize,
        candidates: &[String],
        line_starts: &mut Option<Vec<usize>>,
        out: &mut BTreeSet<usize>,
    ) {
        for key in candidates {
            if out.len() >= MAX_VAULT_LEAK_LINES {
                break;
            }
            let Some(entry) = self.entries.get(key) else {
                continue;
            };
            let needle = entry.buffer.as_bytes();
            let Some(end) = start.checked_add(needle.len()) else {
                continue;
            };
            if end <= hay.len()
                && hay.get(start..end) == Some(needle)
                && is_right_boundary(hay, end)
            {
                let starts = line_starts.get_or_insert_with(|| compute_line_starts(hay));
                record_line_span(starts, start, end, out);
            }
        }
    }
}

fn record_whole_token_matches(
    hay: &[u8],
    needle: &[u8],
    line_starts: &mut Option<Vec<usize>>,
    out: &mut BTreeSet<usize>,
) {
    let Some(&first) = needle.first() else {
        return;
    };
    let last_start = hay.len().saturating_sub(needle.len());
    let mut offset = 0usize;
    while offset <= last_start && out.len() < MAX_VAULT_LEAK_LINES {
        let Some(window) = hay.get(offset..=last_start) else {
            break;
        };
        let Some(rel) = window.iter().position(|&b| b == first) else {
            break;
        };
        let start = offset + rel;
        let end = start + needle.len();
        if hay.get(start..end) == Some(needle) && is_whole_token(hay, start, end) {
            let starts = line_starts.get_or_insert_with(|| compute_line_starts(hay));
            record_line_span(starts, start, end, out);
        }
        // Both paths scan byte slices, including overlapping starts within a match.
        offset = start + 1;
    }
}

fn record_line_span(line_starts: &[usize], start: usize, end: usize, out: &mut BTreeSet<usize>) {
    let first_line = line_number_at(line_starts, start);
    let last_line = line_number_at(line_starts, end.saturating_sub(1));
    for line in first_line..=last_line {
        if out.len() >= MAX_VAULT_LEAK_LINES {
            break;
        }
        let _inserted = out.insert(line);
    }
}

fn is_left_boundary(hay: &[u8], start: usize) -> bool {
    start == 0 || hay.get(start - 1).is_some_and(|&b| !is_token_byte(b))
}

fn is_right_boundary(hay: &[u8], end: usize) -> bool {
    end == hay.len() || hay.get(end).is_some_and(|&b| !is_token_byte(b))
}

fn is_whole_token(hay: &[u8], start: usize, end: usize) -> bool {
    is_left_boundary(hay, start) && is_right_boundary(hay, end)
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn compute_line_starts(bytes: &[u8]) -> Vec<usize> {
    let mut starts = vec![0];
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' && idx + 1 < bytes.len() {
            starts.push(idx + 1);
        }
    }
    starts
}

fn line_number_at(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}
