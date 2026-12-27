//! Per-family admission caps, two-phase root-cause priority ordering, and closed-world omission
//! summaries for `ReportMode::Agent` digests when `DrillAccess::StoredRef` is available.

use std::cmp::Reverse;
use std::collections::HashMap;

use super::super::DrillAccess;
use super::plan::BlockPlan;

/// Maximum unique blocks of one family emitted verbatim in `StoredRef` first responses.
const FAMILY_INLINE_MAX: usize = 6;
/// Number of representative blocks (First + Last) retained when a family floods past inline max.
const FLOOD_FAMILY_SAMPLE: usize = 2;
/// Global cap on additional (`occ >= 1`) blocks beyond the first representative of each family.
const MAX_EXTRA_BLOCKS_STORED: usize = 12;
/// Reserved byte ceiling for the closed-world `omitted by family:` summary line.
pub(super) const MAX_FAMILY_SUMMARY_BYTES: usize = 256;

const FAMILY_SUMMARY_PREFIX: &str = "... omitted by family: ";
const FAMILY_SUMMARY_SEP: &str = " | ";
const FAMILY_SUMMARY_MORE: &str = " | ...";

struct OmittedFamily {
    priority: u8,
    plan_idx: usize,
    count: usize,
    first_line: usize,
    last_line: usize,
}

/// Computes block admission order.
///
/// - `DrillAccess::Offline` keeps the exact historical `(priority, occ, idx)` order over all blocks.
/// - `DrillAccess::StoredRef` uses two-phase admission: Pass 0 admits `occ == 0` of every unique
///   `(priority, family)` before any repeat; Pass 1 admits small-family repeats (`<= 6`) and the
///   Last representative of flooding families (`> 6`), capped at `MAX_EXTRA_BLOCKS_STORED`.
pub(super) fn select_admission_order(plans: &[BlockPlan], drill: DrillAccess) -> Vec<usize> {
    match drill {
        DrillAccess::Offline => offline_priority_order(plans),
        DrillAccess::StoredRef => stored_ref_priority_order(plans),
    }
}

/// Conservative upper bound on the byte length of `build_omitted_blocks_notice`.
pub(super) fn max_omitted_notice_bytes(total: usize, max_line: usize, drill: DrillAccess) -> usize {
    let base = format!("... (+{total} omitted error blocks, L{max_line}..{max_line})\n").len();
    match drill {
        DrillAccess::Offline => base,
        DrillAccess::StoredRef => base.saturating_add(MAX_FAMILY_SUMMARY_BYTES),
    }
}

/// Renders exact omitted-block coordinates (line 1) plus a closed-world per-family breakdown
/// (line 2, `<= 256 B`, `StoredRef` only).
pub(super) fn build_omitted_blocks_notice(plans: &[BlockPlan], drill: DrillAccess) -> String {
    let mut count = 0usize;
    let mut first = usize::MAX;
    let mut last = 0usize;
    for plan in plans {
        if !plan.admitted {
            count += 1;
            first = first.min(plan.source_line);
            last = last.max(plan.source_line);
        }
    }
    if count == 0 {
        return String::new();
    }
    let unit = if count == 1 { "block" } else { "blocks" };
    let mut notice = if first == last {
        format!("... (+{count} omitted error {unit}, L{first})\n")
    } else {
        format!("... (+{count} omitted error {unit}, L{first}..{last})\n")
    };
    if drill == DrillAccess::StoredRef {
        append_family_summary(plans, &mut notice);
    }
    notice
}

fn offline_priority_order(plans: &[BlockPlan]) -> Vec<usize> {
    let mut family_counts: HashMap<(u8, &str), usize> = HashMap::new();
    let mut keys: Vec<(u8, usize, usize)> = Vec::with_capacity(plans.len());
    for (idx, plan) in plans.iter().enumerate() {
        let entry = family_counts
            .entry((plan.priority, plan.family.as_str()))
            .or_insert(0);
        let occ = *entry;
        *entry += 1;
        keys.push((plan.priority, occ, idx));
    }
    keys.sort_unstable();
    keys.into_iter().map(|(_, _, idx)| idx).collect()
}

fn stored_ref_priority_order(plans: &[BlockPlan]) -> Vec<usize> {
    let mut family_totals: HashMap<(u8, &str), usize> = HashMap::new();
    for plan in plans {
        *family_totals
            .entry((plan.priority, plan.family.as_str()))
            .or_insert(0) += 1;
    }

    let mut family_seen: HashMap<(u8, &str), usize> = HashMap::new();
    let mut pass0: Vec<(u8, usize)> = Vec::new();
    let mut pass1: Vec<(u8, usize, usize)> = Vec::new();

    for (idx, plan) in plans.iter().enumerate() {
        let key = (plan.priority, plan.family.as_str());
        let total = family_totals.get(&key).copied().unwrap_or(1);
        let entry = family_seen.entry(key).or_insert(0);
        let occ = *entry;
        *entry += 1;

        if occ == 0 {
            pass0.push((plan.priority, idx));
        } else if total <= FAMILY_INLINE_MAX {
            pass1.push((plan.priority, occ, idx));
        } else if is_sampled_flood_tail(occ, total) {
            pass1.push((plan.priority, 1, idx));
        }
    }

    pass0.sort_unstable();
    pass1.sort_unstable();
    pass1.truncate(MAX_EXTRA_BLOCKS_STORED);

    let mut order = Vec::with_capacity(pass0.len() + pass1.len());
    order.extend(pass0.into_iter().map(|(_, idx)| idx));
    order.extend(pass1.into_iter().map(|(_, _, idx)| idx));
    order
}

const fn is_sampled_flood_tail(occ: usize, total: usize) -> bool {
    FLOOD_FAMILY_SAMPLE >= 2 && occ + 1 == total
}

fn append_family_summary(plans: &[BlockPlan], out: &mut String) {
    let mut groups: HashMap<(u8, &str), (usize, usize, usize, usize)> = HashMap::new();
    for (idx, plan) in plans.iter().enumerate() {
        if plan.admitted {
            continue;
        }
        let entry = groups
            .entry((plan.priority, plan.family.as_str()))
            .or_insert((idx, 0, usize::MAX, 0));
        entry.1 += 1;
        entry.2 = entry.2.min(plan.source_line);
        entry.3 = entry.3.max(plan.source_line);
    }
    if groups.is_empty() {
        return;
    }
    let mut entries: Vec<OmittedFamily> = groups
        .into_iter()
        .map(
            |((priority, _), (plan_idx, count, first_line, last_line))| OmittedFamily {
                priority,
                plan_idx,
                count,
                first_line,
                last_line,
            },
        )
        .collect();
    entries.sort_unstable_by_key(|e| {
        let fam = plans.get(e.plan_idx).map_or("", |p| p.family.as_str());
        (e.priority, Reverse(e.count), e.first_line, fam)
    });

    let mut line = String::from(FAMILY_SUMMARY_PREFIX);
    let mut added = 0usize;
    for (pos, entry) in entries.iter().enumerate() {
        let fam = plans.get(entry.plan_idx).map_or("", |p| p.family.as_str());
        let item = format_family_entry(fam, entry);
        let sep = if added > 0 { FAMILY_SUMMARY_SEP } else { "" };
        let has_more = pos + 1 < entries.len();
        let tail_reserve = if has_more {
            FAMILY_SUMMARY_MORE.len() + 1
        } else {
            1
        };
        if line.len() + sep.len() + item.len() + tail_reserve <= MAX_FAMILY_SUMMARY_BYTES {
            line.push_str(sep);
            line.push_str(&item);
            added += 1;
        } else {
            if added > 0 {
                line.push_str(FAMILY_SUMMARY_MORE);
            }
            break;
        }
    }
    if added > 0 {
        line.push('\n');
        out.push_str(&line);
    }
}

fn format_family_entry(family: &str, entry: &OmittedFamily) -> String {
    if entry.first_line == entry.last_line {
        format!("{family} +{} (L{})", entry.count, entry.first_line)
    } else {
        format!(
            "{family} +{} (L{}..L{})",
            entry.count, entry.first_line, entry.last_line
        )
    }
}
