//! Exact string interning and multiset edit-distance lower bound for Myers diff.
//!
//! Each distinct line in `old` receives a non-zero 32-bit [`OldLineId`] (`1..=u32::MAX`)
//! paired with its multiplicity in `old`. Each line in `new` is mapped to [`NewLineId`]:
//! `Some(id)` when equal to a line in `old`, or [`NewLineId::NO_MATCH`] (`None`,
//! niche-encoded as `0`) otherwise.
//!
//! Because [`OldLineId`] cannot hold `NO_MATCH` and [`NewLineId`] does not implement
//! equality with itself, Myers can only compare `old[i] == new[j]`, where
//! `old_ids[i] == new_ids[j]` holds if and only if `old[i] == new[j]`.
//!
//! Simultaneously, Pass 2 tracks `max_lcs = sum_s min(count_old(s), count_new(s))`,
//! yielding an exact lower bound `D >= (n - max_lcs) + (m - max_lcs)`. Before
//! allocating the `HashMap`, large inputs also run a zero-allocation stack
//! histogram L1 pre-check over a deterministic bucket projection (`B = 1024` or
//! `4096`), proving `D >= sum_b |c_old[b] - c_new[b]| > budget` with `0%` false
//! positives so dense mismatches skip `HashMap` construction altogether.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::num::NonZeroU32;

/// Minimum combined line count before running the stack histogram pre-check.
const HISTOGRAM_MIN_LINES: usize = 1_024;

/// Combined line count threshold switching from 1024-bucket (`4 KiB`) to
/// 4096-bucket (`16 KiB`) stack histogram.
const HISTOGRAM_LARGE_LINES: usize = 4_096;

const BUCKETS_MEDIUM: usize = 1_024;
const BUCKETS_LARGE: usize = 4_096;

const MIX_K1: u64 = 0x9e37_79b9_7f4a_7c15;
const MIX_K2: u64 = 0xbf58_476d_1ce4_e5b9;
const MIX_K3: u64 = 0x94d0_49bb_1331_11eb;

/// Non-zero 4-byte identifier for a line in `old` (`1..=u32::MAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OldLineId(NonZeroU32);

/// 4-byte niche-optimized identifier for a line in `new`.
///
/// Intentionally does not implement `PartialEq<NewLineId>`, preventing any
/// comparison between two [`NewLineId::NO_MATCH`] sentinels at compile time.
#[derive(Debug, Clone, Copy)]
pub(super) struct NewLineId(Option<OldLineId>);

impl NewLineId {
    const NO_MATCH: Self = Self(None);
}

impl PartialEq<NewLineId> for OldLineId {
    #[inline]
    fn eq(&self, other: &NewLineId) -> bool {
        other.0 == Some(*self)
    }
}

/// Result of exact string interning and multiset lower-bound filtering.
pub(super) enum InternPlan {
    /// Proven `n + m - 2 * LCS >= n + m - 2 * max_lcs > budget`; fall back immediately.
    ExceedsBudget,
    /// Lossless 4-byte ID slices preserving `old[i] == new[j] <=> old_ids[i] == new_ids[j]`.
    Mapped {
        old: Vec<OldLineId>,
        new: Vec<NewLineId>,
    },
    /// More than `u32::MAX` distinct lines in `old`; fall back to direct `&str` Myers.
    IdSpaceExhausted,
}

/// Per-line index entry stored while interning `old`.
struct OldEntry {
    id: OldLineId,
    remaining: usize,
}

type LineTable<'a> = HashMap<&'a str, OldEntry>;

/// Intern `old` and `new` into 4-byte IDs while enforcing the multiset lower bound.
pub(super) fn intern_lines(old: &[&str], new: &[&str], budget: usize) -> InternPlan {
    let total = old.len().saturating_add(new.len());
    if total >= HISTOGRAM_MIN_LINES && total > budget && histogram_exceeds_budget(old, new, budget)
    {
        return InternPlan::ExceedsBudget;
    }
    let Some((mut table, old_ids)) = index_old(old) else {
        return InternPlan::IdSpaceExhausted;
    };
    map_new(old.len(), new, budget, &mut table, old_ids)
}

/// Zero-allocation stack histogram L1 lower bound (`0%` false positives).
///
/// For any deterministic map `f: &str -> 0..N`, equal lines land in the same
/// bucket, so `LCS(old, new) <= sum_b min(c_old[b], c_new[b])` and therefore
/// `D(old, new) = |old| + |new| - 2 * LCS >= sum_b |c_old[b] - c_new[b]|`.
fn histogram_exceeds_budget(old: &[&str], new: &[&str], budget: usize) -> bool {
    let total = old.len().saturating_add(new.len());
    if total <= budget {
        return false;
    }
    if total >= HISTOGRAM_LARGE_LINES {
        histogram_l1_exceeds::<BUCKETS_LARGE>(old, new, budget)
    } else {
        histogram_l1_exceeds::<BUCKETS_MEDIUM>(old, new, budget)
    }
}

fn histogram_l1_exceeds<const N: usize>(old: &[&str], new: &[&str], budget: usize) -> bool {
    if i32::try_from(old.len()).is_err() || i32::try_from(new.len()).is_err() {
        return false;
    }
    let Ok(budget_u64) = u64::try_from(budget) else {
        return false;
    };
    let mask = N - 1;
    let mut counts = [0i32; N];
    for &line in old {
        if let Some(cell) = counts.get_mut(line_bucket(line, mask)) {
            *cell = cell.wrapping_add(1);
        }
    }
    for &line in new {
        if let Some(cell) = counts.get_mut(line_bucket(line, mask)) {
            *cell = cell.wrapping_sub(1);
        }
    }
    let mut l1: u64 = 0;
    for count in counts {
        l1 = l1.saturating_add(u64::from(count.unsigned_abs()));
        if l1 > budget_u64 {
            return true;
        }
    }
    false
}

#[inline]
fn line_bucket(line: &str, mask: usize) -> usize {
    let bytes = line.as_bytes();
    let mut h = fold_short(&bytes.len().to_le_bytes()).wrapping_add(MIX_K1);
    if let Some(max_off) = bytes.len().checked_sub(8) {
        let mid_off = if bytes.len() <= 32 {
            max_off.min(16)
        } else {
            max_off / 2
        };
        h = (h ^ load_u64_le(bytes, 0)).wrapping_mul(MIX_K2);
        h = (h ^ load_u64_le(bytes, max_off.min(8))).wrapping_mul(MIX_K3);
        h = (h ^ load_u64_le(bytes, mid_off)).wrapping_mul(MIX_K1);
        h ^= load_u64_le(bytes, max_off);
    } else {
        h ^= fold_short(bytes);
    }
    let [b0, b1, ..] = mix64(h).to_le_bytes();
    usize::from(u16::from_le_bytes([b0, b1])) & mask
}

#[inline]
fn load_u64_le(bytes: &[u8], start: usize) -> u64 {
    match bytes.get(start..).and_then(|tail| tail.first_chunk::<8>()) {
        Some(chunk) => u64::from_le_bytes(*chunk),
        None => 0,
    }
}

#[inline]
fn fold_short(bytes: &[u8]) -> u64 {
    let mut acc: u64 = 0;
    for &byte in bytes {
        acc = acc.rotate_left(8) ^ u64::from(byte);
    }
    acc
}

#[inline]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(MIX_K2);
    x ^= x >> 27;
    x = x.wrapping_mul(MIX_K3);
    x ^ (x >> 31)
}

fn index_old<'a>(old: &[&'a str]) -> Option<(LineTable<'a>, Vec<OldLineId>)> {
    let mut table: LineTable<'a> = HashMap::with_capacity(old.len());
    let mut old_ids = Vec::with_capacity(old.len());
    let mut next_id = Some(NonZeroU32::MIN);
    for &line in old {
        let id = match table.entry(line) {
            Entry::Occupied(mut entry) => {
                let slot = entry.get_mut();
                slot.remaining += 1;
                slot.id
            }
            Entry::Vacant(entry) => {
                let raw = next_id?;
                next_id = raw.checked_add(1);
                let id = OldLineId(raw);
                entry.insert(OldEntry { id, remaining: 1 });
                id
            }
        };
        old_ids.push(id);
    }
    Some((table, old_ids))
}

fn map_new(
    old_len: usize,
    new: &[&str],
    budget: usize,
    table: &mut LineTable<'_>,
    old_ids: Vec<OldLineId>,
) -> InternPlan {
    let new_len = new.len();
    let mut new_ids = Vec::with_capacity(new_len);
    let mut max_lcs: usize = 0;
    let mut excess_new: usize = 0;
    for &line in new {
        if let Some(slot) = table.get_mut(line) {
            new_ids.push(NewLineId(Some(slot.id)));
            if slot.remaining > 0 {
                slot.remaining -= 1;
                max_lcs += 1;
                continue;
            }
        } else {
            new_ids.push(NewLineId::NO_MATCH);
        }
        excess_new += 1;
        let upper_lcs = old_len.min(new_len.saturating_sub(excess_new));
        if multiset_lower_bound(old_len, new_len, upper_lcs) > budget {
            return InternPlan::ExceedsBudget;
        }
    }
    if multiset_lower_bound(old_len, new_len, max_lcs) > budget {
        return InternPlan::ExceedsBudget;
    }
    InternPlan::Mapped {
        old: old_ids,
        new: new_ids,
    }
}

/// Exact edit-distance lower bound `n + m - 2 * upper_lcs` computed without
/// intermediate overflow (`upper_lcs <= min(n, m)`).
fn multiset_lower_bound(old_len: usize, new_len: usize, upper_lcs: usize) -> usize {
    old_len
        .saturating_sub(upper_lcs)
        .saturating_add(new_len.saturating_sub(upper_lcs))
}

#[cfg(test)]
mod tests;
