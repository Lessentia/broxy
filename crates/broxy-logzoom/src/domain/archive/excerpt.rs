//! Bounded excerpt extraction, source-coordinate jump composition, and structural novelty hash.

use broxy_vault::Zeroizing;

use super::super::window::{CAPTURE_BYTES, LineMap, Window};
use super::blocks::{BLOCK_RAW_TARGET, BlockLog, CompressedBlock};

const MAX_LINE_MAP_JUMPS: usize = 513;

impl BlockLog {
    /// Builds a `<= CAPTURE_BYTES` display excerpt and exact source-coordinate jump table.
    #[must_use]
    pub fn build_bounded_excerpt(&self) -> (String, Vec<(usize, usize)>) {
        let mut scratch = Zeroizing::new(Vec::with_capacity(BLOCK_RAW_TARGET));
        if self.raw_bytes() <= CAPTURE_BYTES {
            let mut out = String::with_capacity(self.raw_bytes());
            for idx in 0..self.blocks.len() {
                if let Ok(text) = self.decompress_block(idx, &mut scratch) {
                    out.push_str(text);
                }
            }
            return (out, self.jumps());
        }
        let mut window = Window::default();
        for idx in 0..self.blocks.len() {
            if let Ok(text) = self.decompress_block(idx, &mut scratch) {
                window.push(text);
            }
        }
        let (excerpt, local_jumps) = window.finish();
        let full_map = self.line_map();
        if !full_map.has_gaps() {
            return (excerpt, local_jumps);
        }
        compose_excerpt_jumps(&full_map, local_jumps, excerpt.lines().count())
            .map_or_else(|| self.build_head_tail_excerpt(&mut scratch), |jumps| (excerpt, jumps))
    }

    fn build_head_tail_excerpt(&self, scratch: &mut Vec<u8>) -> (String, Vec<(usize, usize)>) {
        let (mut head_end, mut bytes) = (0usize, 0usize);
        for (idx, b) in self.blocks.iter().enumerate() {
            let cont =
                idx == 0 || self.blocks.get(idx - 1).is_some_and(|p| p.contiguous_with(b));
            if idx > 0 && (!cont || bytes.saturating_add(b.raw_len) > CAPTURE_BYTES / 2) {
                break;
            }
            (bytes, head_end) = (bytes.saturating_add(b.raw_len), idx + 1);
        }
        let mut tail_start = self.blocks.len();
        for idx in (head_end..self.blocks.len()).rev() {
            let Some(b) = self.blocks.get(idx) else {
                break;
            };
            let cont = idx + 1 == self.blocks.len()
                || self.blocks.get(idx + 1).is_some_and(|n| b.contiguous_with(n));
            if tail_start < self.blocks.len()
                && (!cont || bytes.saturating_add(b.raw_len) > CAPTURE_BYTES)
            {
                break;
            }
            (bytes, tail_start) = (bytes.saturating_add(b.raw_len), idx);
        }
        let (mut out, mut jumps, mut retained, mut last_skip) =
            (String::new(), Vec::new(), 0usize, 0usize);
        for idx in (0..head_end).chain(tail_start..self.blocks.len()) {
            let Some(b) = self.blocks.get(idx) else {
                continue;
            };
            let Ok(text) = self.decompress_block(idx, scratch) else {
                continue;
            };
            let skip = b.first_source_line.saturating_sub(retained + 1);
            if skip > last_skip {
                jumps.push((retained + 1, skip));
                last_skip = skip;
            }
            out.push_str(text);
            retained = retained.saturating_add(b.line_count);
        }
        (out, jumps)
    }
}

pub(super) fn protected_count<'a>(
    blocks: impl Iterator<Item = &'a CompressedBlock>,
    ram_limit: usize,
    raw_limit: usize,
) -> usize {
    let (mut count, mut ram, mut raw) = (0usize, 0usize, 0usize);
    for b in blocks {
        let (nr, nw) = (ram.saturating_add(b.ram_bytes()), raw.saturating_add(b.raw_len));
        if count > 0 && (nr > ram_limit || nw > raw_limit) {
            break;
        }
        (ram, raw, count) = (nr, nw, count + 1);
    }
    count
}

fn compose_excerpt_jumps(
    full_map: &LineMap,
    local_jumps: Vec<(usize, usize)>,
    excerpt_lines: usize,
) -> Option<Vec<(usize, usize)>> {
    let local_map = LineMap::new(local_jumps, excerpt_lines).ok()?;
    let (mut composed, mut last_skip) = (Vec::new(), 0usize);
    for row in 1..=excerpt_lines {
        let skip = full_map.source(local_map.source(row)).saturating_sub(row);
        if skip > last_skip {
            if composed.len() >= MAX_LINE_MAP_JUMPS {
                return None;
            }
            composed.push((row, skip));
            last_skip = skip;
        }
    }
    Some(composed)
}

pub(super) fn skeleton_hash(line: &str) -> u64 {
    let (mut hash, mut in_digits, mut in_space) = (0xcbf2_9ce4_8422_2325u64, false, false);
    let trimmed = line.trim_end_matches(['\r', '\n']).trim();
    for byte in trimmed.bytes().take(512) {
        let norm = match byte {
            b'0'..=b'9' => {
                in_space = false;
                if in_digits {
                    continue;
                }
                in_digits = true;
                b'#'
            }
            b if b.is_ascii_whitespace() => {
                in_digits = false;
                if in_space {
                    continue;
                }
                in_space = true;
                b' '
            }
            b => {
                (in_digits, in_space) = (false, false);
                b.to_ascii_lowercase()
            }
        };
        hash = (hash ^ u64::from(norm)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}
