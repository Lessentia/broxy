//! Byte-exact comparison and zero-context unified patches.

mod intern;
mod myers;

use super::compare::{DiffKind, compare_bytes};
use intern::InternPlan;

/// Below this combined line count, skip interning and run Myers directly on `&str`.
const SMALL_DIRECT_LIMIT: usize = 64;

/// Even edit-distance cap solved directly on `&str` before the stack histogram so
/// sparse edits (`edges`, `shift`, `repeat`, `lf`, `sparse20`, `sparse30`) finish
/// in one pass without hashing, while dense/columnar mismatches exit in ~32 steps.
const DIRECT_SPARSE_BUDGET: usize = 64;

/// Upper bound reserved per unified hunk header (`@@ -start,len +start,len @@\n`).
const HUNK_HEADER_RESERVE: usize = 64;

const NO_NEWLINE_MARKER: &str = "\n\\ No newline at end of file\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffOutcome {
    Identical,
    TextUnified(String),
    BinaryDiffer {
        len_a: usize,
        len_b: usize,
        first_diff: DiffKind,
    },
}

/// Equal bytes (including binary data) need no decoding. NUL or non-UTF-8
/// content on either side selects the byte/bit comparison.
#[must_use]
pub fn diff_bytes(a: &[u8], b: &[u8], label_a: &str, label_b: &str) -> DiffOutcome {
    if a == b {
        return DiffOutcome::Identical;
    }
    if let (Some(old), Some(new)) = (text(a), text(b)) {
        return DiffOutcome::TextUnified(text_patch(old, new, label_a, label_b).unified);
    }
    match compare_bytes(a, b).diff_kind() {
        None => DiffOutcome::Identical,
        Some(first_diff) => DiffOutcome::BinaryDiffer {
            len_a: a.len(),
            len_b: b.len(),
            first_diff,
        },
    }
}

fn text(bytes: &[u8]) -> Option<&str> {
    if bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    pub identical: bool,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    Keep,
    Delete,
    Insert,
}

#[must_use]
pub fn unified_diff(old: &str, new: &str, label_old: &str, label_new: &str) -> DiffReport {
    if old == new {
        return DiffReport {
            identical: true,
            added_lines: 0,
            removed_lines: 0,
            unified: String::new(),
        };
    }
    text_patch(old, new, label_old, label_new)
}

fn text_patch(old: &str, new: &str, label_old: &str, label_new: &str) -> DiffReport {
    let old: Vec<_> = old.split_inclusive('\n').collect();
    let new: Vec<_> = new.split_inclusive('\n').collect();
    let (prefix, old, new, _) = myers::trim_common(old.as_slice(), new.as_slice());
    let edits = compute_edits(old, new);
    let mut report = DiffReport {
        identical: false,
        added_lines: 0,
        removed_lines: 0,
        unified: format!("--- {label_old}\n+++ {label_new}\n"),
    };
    report.hunks(prefix, old, new, &edits);
    report
}

fn compute_edits(old: &[&str], new: &[&str]) -> Vec<Edit> {
    let mut edits = Vec::with_capacity(old.len().saturating_add(new.len()));
    if old.is_empty() || new.is_empty() || old.len().abs_diff(new.len()) > myers::MAX_D {
        myers::push_fallback(&mut edits, old.len(), new.len());
        return edits;
    }
    let max_budget = myers::MAX_D.min(old.len().saturating_add(new.len()));
    if old.len().saturating_add(new.len()) <= SMALL_DIRECT_LIMIT {
        myers::solve_bounded(old, new, max_budget, &mut edits);
        return edits;
    }
    if max_budget > DIRECT_SPARSE_BUDGET
        && myers::try_fast_sparse(old, new, DIRECT_SPARSE_BUDGET, &mut edits)
    {
        return edits;
    }
    if intern::histogram_l1_exceeds_budget(old, new, max_budget) {
        myers::push_fallback(&mut edits, old.len(), new.len());
        return edits;
    }
    match intern::intern_lines(old, new, max_budget) {
        InternPlan::ExceedsBudget => myers::push_fallback(&mut edits, old.len(), new.len()),
        InternPlan::Mapped {
            old: old_ids,
            new: new_ids,
        } => myers::solve_bounded(
            old_ids.as_slice(),
            new_ids.as_slice(),
            max_budget,
            &mut edits,
        ),
        InternPlan::IdSpaceExhausted => myers::solve_bounded(old, new, max_budget, &mut edits),
    }
    edits
}

impl DiffReport {
    fn hunks(&mut self, prefix: usize, old: &[&str], new: &[&str], edits: &[Edit]) {
        self.unified.reserve(estimate_unified_bytes(old, new, edits));
        let (mut i, mut j) = (0, 0);
        for run in edits.chunk_by(|a, b| (*a == Edit::Keep) == (*b == Edit::Keep)) {
            if run.first() == Some(&Edit::Keep) {
                i += run.len();
                j += run.len();
                continue;
            }
            let removed = run.iter().filter(|e| **e == Edit::Delete).count();
            let added = run.len() - removed;
            let from = range(prefix + i, removed);
            let to = range(prefix + j, added);
            self.unified.push_str(&format!("@@ -{from} +{to} @@\n"));
            for line in old.iter().skip(i).take(removed) {
                push_line(&mut self.unified, '-', line);
            }
            for line in new.iter().skip(j).take(added) {
                push_line(&mut self.unified, '+', line);
            }
            self.removed_lines += removed;
            self.added_lines += added;
            i += removed;
            j += added;
        }
    }
}

fn estimate_unified_bytes(old: &[&str], new: &[&str], edits: &[Edit]) -> usize {
    let (mut i, mut j, mut total) = (0usize, 0usize, 0usize);
    for run in edits.chunk_by(|a, b| (*a == Edit::Keep) == (*b == Edit::Keep)) {
        if run.first() == Some(&Edit::Keep) {
            i += run.len();
            j += run.len();
            continue;
        }
        let removed = run.iter().filter(|e| **e == Edit::Delete).count();
        let added = run.len() - removed;
        total = total.saturating_add(HUNK_HEADER_RESERVE);
        for line in old.iter().skip(i).take(removed) {
            total = total.saturating_add(1).saturating_add(line.len());
        }
        for line in new.iter().skip(j).take(added) {
            total = total.saturating_add(1).saturating_add(line.len());
        }
        i += removed;
        j += added;
    }
    total.saturating_add(2 * NO_NEWLINE_MARKER.len())
}

// An empty range names the preceding line, including line zero at BOF.
fn range(offset: usize, len: usize) -> String {
    let start = offset + usize::from(len != 0);
    format!("{start},{len}")
}

fn push_line(out: &mut String, sigil: char, raw: &str) {
    out.push(sigil);
    out.push_str(raw);
    if !raw.ends_with('\n') {
        out.push_str(NO_NEWLINE_MARKER);
    }
}
