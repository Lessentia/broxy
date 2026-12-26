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
//! During Pass 2, decrementing the per-line `old` multiplicity tracks the exact
//! multiset upper bound `max_lcs = sum_s min(count_old(s), count_new(s))`.
//! Since `D = n + m - 2 * LCS >= (n - max_lcs) + (m - max_lcs)`, inputs whose
//! lower bound exceeds `budget` abort immediately in `O(n + m)` without running Myers.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::num::NonZeroU32;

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
    let Some((mut table, old_ids)) = index_old(old) else {
        return InternPlan::IdSpaceExhausted;
    };
    map_new(old.len(), new, budget, &mut table, old_ids)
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
