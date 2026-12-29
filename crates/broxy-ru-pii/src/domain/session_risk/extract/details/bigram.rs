//! Compile-time index of two-character prefixes for the folded Russian lexicons.

use std::ops::ControlFlow;

const BIGRAM_SLOTS: usize = 32 * 33;

pub(super) struct BigramIndex<const N: usize> {
    first_mask: u32,
    spans: [(u8, u8); BIGRAM_SLOTS],
    pattern_ids: [u8; N],
}

type Candidate = (usize, u8, &'static [u8]);

impl<const N: usize> BigramIndex<N> {
    /// IDs follow lexicon order. The separate tails and IDs share the same stable
    /// bucket order so scanning needs no per-candidate lookup or decoding.
    pub(super) const fn build(mut tables: &[&[&'static str]]) -> (Self, [&'static [u8]; N]) {
        assert!(N <= 255, "bigram index exceeds u8 capacity");
        let mut entries = [(0usize, 0u8, b"".as_slice()); N];
        let (mut first_mask, mut total) = (0u32, 0u8);
        while let Some((&table, more)) = tables.split_first() {
            let mut patterns = table;
            while let Some((&pattern, rest)) = patterns.split_first() {
                let decoded = decode_pattern(pattern);
                assert!(decoded.is_some(), "pattern outside Cyrillic bigram set");
                if let Some((c0, slot, tail)) = decoded {
                    let len = const_usize(total);
                    assert!(len < N, "bigram index entry count mismatch");
                    first_mask |= 1u32 << c0;
                    insert(&mut entries, len, (slot, total, tail));
                    total += 1;
                }
                patterns = rest;
            }
            tables = more;
        }
        assert!(const_usize(total) == N, "bigram index entry count mismatch");
        Self::group(first_mask, &entries)
    }

    const fn group(first_mask: u32, mut entries: &[Candidate]) -> (Self, [&'static [u8]; N]) {
        let mut index = Self {
            first_mask,
            spans: [(0, 0); BIGRAM_SLOTS],
            pattern_ids: [0; N],
        };
        let mut tails = [b"".as_slice(); N];
        let mut ids = index.pattern_ids.as_mut_slice();
        let mut suffixes = tails.as_mut_slice();
        let mut pos = 0u8;
        while let (
            [(slot, id, tail), rest @ ..],
            [next_id, more_ids @ ..],
            [next_tail, more_tails @ ..],
        ) = (entries, ids, suffixes)
        {
            let (_, bucket) = index.spans.split_at_mut(*slot);
            if let [(start, count), ..] = bucket {
                if *count == 0 {
                    *start = pos;
                }
                *count += 1;
            }
            *next_id = *id;
            *next_tail = *tail;
            pos += 1;
            entries = rest;
            ids = more_ids;
            suffixes = more_tails;
        }
        (index, tails)
    }

    fn span(&self, c0: u8, c1: u8) -> Option<(usize, usize)> {
        let &(start, count) = self.spans.get(usize::from(c0) * 33 + usize::from(c1))?;
        let start = usize::from(start);
        (count > 0).then_some((start, start + usize::from(count)))
    }

    pub(super) fn scan<B>(
        &self,
        tails: &[&[u8]; N],
        folded: &str,
        mut on_match: impl FnMut(u8, usize) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        let total_len = folded.len();
        let mut rest = folded.as_bytes();
        while let Some((&b0, after_b0)) = rest.split_first() {
            if b0 != 0xD0 && b0 != 0xD1 {
                rest = after_b0;
                continue;
            }
            let Some((&b1, after_c0)) = after_b0.split_first() else {
                break;
            };
            if let Some(c0) = cyr_idx(b0, b1)
                && (self.first_mask & (1u32 << c0)) != 0
                && let Some((c1, tail)) = split_second(after_c0)
                && let Some((start, end)) = self.span(c0, c1)
                && let Some(ids) = self.pattern_ids.get(start..end)
                && let Some(patterns) = tails.get(start..end)
            {
                let pos = total_len.saturating_sub(rest.len());
                for (&id, &pat_tail) in ids.iter().zip(patterns) {
                    if tail.starts_with(pat_tail) {
                        on_match(id, pos)?;
                    }
                }
            }
            rest = after_c0;
        }
        ControlFlow::Continue(())
    }
}

const fn insert(entries: &mut [Candidate], len: usize, entry: Candidate) {
    let (mut prefix, free) = entries.split_at_mut(len);
    if let [dest, ..] = free {
        let mut target = dest;
        while let [rest @ .., prev] = prefix {
            if prev.0 <= entry.0 {
                break;
            }
            *target = *prev;
            target = prev;
            prefix = rest;
        }
        *target = entry;
    }
}

const fn decode_pattern(pat: &'static str) -> Option<(u8, usize, &'static [u8])> {
    let [b0, b1, rest @ ..] = pat.as_bytes() else {
        return None;
    };
    let (Some(c0), Some((c1, tail))) = (cyr_idx(*b0, *b1), split_second(rest)) else {
        return None;
    };
    Some((c0, const_usize(c0) * 33 + const_usize(c1), tail))
}

#[inline]
const fn cyr_idx(b0: u8, b1: u8) -> Option<u8> {
    if b0 == 0xD0 && matches!(b1, 0xB0..=0xBF) {
        Some(b1 - 0xB0)
    } else if b0 == 0xD1 && matches!(b1, 0x80..=0x8F) {
        Some(b1 - 0x80 + 16)
    } else {
        None
    }
}

#[inline]
const fn split_second(rest: &[u8]) -> Option<(u8, &[u8])> {
    if let [b' ', tail @ ..] = rest {
        return Some((32, tail));
    }
    if let [b2, b3, tail @ ..] = rest
        && let Some(c1) = cyr_idx(*b2, *b3)
    {
        return Some((c1, tail));
    }
    None
}

const fn const_usize(mut rem: u8) -> usize {
    let mut out = 0usize;
    while rem > 0 {
        out += 1;
        rem -= 1;
    }
    out
}
