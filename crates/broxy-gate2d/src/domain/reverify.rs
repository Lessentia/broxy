//! Build the view for a second opinion from original UTF-8 ranges. Never
//! send a neutral placeholder back across the protocol as a predicted span.
use super::{
    defense::breaks,
    window::{Resolve, merge_with, prefer},
    wire::{Hit, Kind},
};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use std::ops::Range;

type Piece = (Range<usize>, Kind);

/// Sorted, non-overlapping armored locks for `O(log L)` queries.
/// Merges strictly overlapping spans (`start < last.end`) while keeping adjacent locks distinct.
pub(crate) struct ArmoredLocks(Vec<Range<usize>>);
impl ArmoredLocks {
    pub(crate) fn scan(text: &str) -> Self {
        if !text.as_bytes().iter().any(|&b| matches!(b, b'@' | b'{')) {
            return Self(Vec::new());
        }
        Self(merge_overlapping_locks(armored_ranges(text)))
    }
    pub(crate) fn overlaps(&self, span: &Range<usize>) -> bool {
        let idx = self.0.partition_point(|r| r.end <= span.start);
        self.0.get(idx).is_some_and(|r| r.start < span.end)
    }
}
fn merge_overlapping_locks(raw: Vec<Range<usize>>) -> Vec<Range<usize>> {
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(raw.len());
    for r in raw {
        if r.start >= r.end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && r.start < last.end
        {
            last.end = last.end.max(r.end);
        } else {
            merged.push(r);
        }
    }
    merged
}
fn expand_clause(
    text: &str,
    range: Range<usize>,
    points: &[usize],
) -> Result<Range<usize>, &'static str> {
    let left = points
        .partition_point(|&i| i <= range.start)
        .checked_sub(1)
        .and_then(|idx| points.get(idx))
        .copied()
        .ok_or("clause head")?;
    let right = points
        .get(points.partition_point(|&i| i < range.end))
        .copied()
        .ok_or("clause tail")?;
    let clause = text.get(left..right).ok_or("bad clause")?;
    Ok(
        (left + clause.len() - clause.trim_start().len()).min(range.start)
            ..(left + clause.trim_end().len()).max(range.end),
    )
}

#[derive(Default, Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Markers {
    #[default]
    Words,
    Codes,
    #[serde(skip)]
    Blank,
}
fn marker(kind: Kind, markers: Markers) -> &'static str {
    if matches!(markers, Markers::Blank) {
        return " ";
    }
    if matches!(markers, Markers::Codes) {
        return match kind {
            Kind::Person => "[P]",
            Kind::Employee => "[E]",
            Kind::Patient => "[M]",
            Kind::Address => "[A]",
            Kind::CommercialSecret => "[C]",
        };
    }
    match kind {
        Kind::Person => "[ЛИЦО]",
        Kind::Employee => "[СОТРУДНИК]",
        Kind::Patient => "[ПАЦИЕНТ]",
        Kind::Address => "[АДРЕС]",
        Kind::CommercialSecret => "[УСЛОВИЕ]",
    }
}
fn exact(
    text: &str,
    hits: Vec<Hit>,
    rule: Option<Resolve>,
    locks: &ArmoredLocks,
) -> Result<Vec<Piece>, &'static str> {
    let resolve = rule.unwrap_or(|_, _| Err("ambiguous overlap"));
    let mut parts = Vec::new();
    for hit in hits {
        if hit.substring.is_empty() {
            return Err("empty prediction");
        }
        let mut found = false;
        for (a, s) in text.match_indices(&hit.substring) {
            found = true;
            let span = a..a + s.len();
            if parts.len() >= 8192 || locks.overlaps(&span) {
                return Err("unverifiable region");
            }
            parts.push((span, hit.kind));
        }
        if !found {
            return Err("empty prediction");
        }
    }
    parts.sort_by_key(|(r, _)| r.start);
    let mut merged: Vec<Piece> = Vec::with_capacity(parts.len());
    for (r, k) in parts {
        if let Some((last, class)) = merged.last_mut()
            && (last.end > r.start
                || (rule.is_some()
                    && *class == k
                    && text.get(last.end..r.start).is_some_and(|s| {
                        s.len() <= 4 && s.chars().all(|c| matches!(c, ' ' | '\u{a0}' | '\t'))
                    })))
        {
            *class = resolve(*class, k)?;
            last.end = last.end.max(r.end);
        } else {
            merged.push((r, k));
        }
    }
    Ok(merged)
}
fn residual_into(
    text: &str,
    clause: &Range<usize>,
    parts: &[Piece],
    markers: Markers,
    output: &mut String,
) -> Result<(), &'static str> {
    output.clear();
    let mut left = clause.start;
    for (r, kind) in parts {
        output.push_str(text.get(left..r.start).ok_or("bad mask head")?);
        output.push_str(marker(*kind, markers));
        left = r.end;
    }
    output.push_str(text.get(left..clause.end).ok_or("bad mask tail")?);
    Ok(())
}
pub(crate) fn widen_with_locks(
    text: &str,
    clause: Range<usize>,
    kind: Kind,
    locks: &ArmoredLocks,
    result: &mut Vec<(Range<usize>, Kind)>,
) -> Result<(), &'static str> {
    let mut left = clause.start;
    let mut add = |r: Range<usize>| -> Result<(), &'static str> {
        let raw = text.get(r.clone()).ok_or("split lock")?;
        if !raw.trim().is_empty() {
            result.push((
                r.end - raw.trim_start().len()..r.start + raw.trim_end().len(),
                kind,
            ));
        }
        Ok(())
    };
    let start_idx = locks.0.partition_point(|r| r.end <= clause.start);
    let Some(tail) = locks.0.get(start_idx..) else {
        return add(left..clause.end);
    };
    for r in tail {
        if r.start >= clause.end {
            break;
        }
        if r.start < clause.start || r.end > clause.end {
            return Err("partial lock");
        }
        if left < r.start {
            add(left..r.start)?;
        }
        left = left.max(r.end);
    }
    add(left..clause.end)
}
pub fn widen(
    text: &str,
    clause: Range<usize>,
    kind: Kind,
    result: &mut Vec<(Range<usize>, Kind)>,
) -> Result<(), &'static str> {
    widen_with_locks(text, clause, kind, &ArmoredLocks::scan(text), result)
}
pub fn apply(
    text: &str,
    hits: Vec<Hit>,
    is_clear: impl FnMut(&str) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    with_markers(text, hits, Markers::Words, is_clear)
}
pub fn with_markers(
    text: &str,
    hits: Vec<Hit>,
    markers: Markers,
    mut is_clear: impl FnMut(&str) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    if hits.is_empty() {
        return Ok((Vec::new(), 0));
    }
    review(text, hits, markers, breaks(text), None, |view, _| {
        is_clear(view)
    })
}
pub fn structured(
    text: &str,
    hits: Vec<Hit>,
    markers: Markers,
    mut is_clear: impl FnMut(&str) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    structured_local(text, hits, markers, |view, _| is_clear(view))
}
/// A name in one clause cannot relax the check on the rest of the document.
pub fn structured_local(
    text: &str,
    mut hits: Vec<Hit>,
    markers: Markers,
    is_clear: impl FnMut(&str, bool) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    for doc_hit in super::adjudicate::ru_identity_document_hits(text) {
        if !hits.iter().any(|h| h.substring == doc_hit.substring) {
            hits.push(doc_hit);
        }
    }
    if hits.is_empty() {
        return Ok((Vec::new(), 0));
    }
    review(
        text,
        hits,
        markers,
        super::adjudicate::boundaries(text),
        Some(prefer),
        is_clear,
    )
}
fn clause_has_named(text: &str, group: &[Piece]) -> bool {
    group.iter().any(|(r, k)| {
        *k == Kind::Person
            && text.get(r.clone()).is_some_and(|s| {
                s.starts_with(char::is_uppercase)
                    && s.chars().nth(1).is_some()
                    && !s.contains(char::is_numeric)
            })
    })
}
fn review(
    text: &str,
    hits: Vec<Hit>,
    markers: Markers,
    points: Vec<usize>,
    rule: Option<Resolve>,
    mut is_clear: impl FnMut(&str, bool) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    let resolve = rule.unwrap_or(Kind::combine);
    let locks = ArmoredLocks::scan(text);
    let parts = exact(text, hits, rule, &locks)?;

    let mut i = 0;
    let mut result = Vec::with_capacity(parts.len());
    let mut view = String::new();
    let mut promoted = 0;
    while let Some((r, kind)) = parts.get(i) {
        let mut clause = expand_clause(text, r.clone(), &points)?;
        if rule.is_some() {
            for (other, _) in parts.iter().skip(i + 1) {
                if other.start >= clause.end {
                    break;
                }
                if other.end > clause.end {
                    clause.end = expand_clause(text, other.clone(), &points)?.end;
                }
            }
        }
        let j = parts.partition_point(|(p, _)| p.start < clause.end);
        let group = parts.get(i..j).ok_or("crossed clauses")?;
        if group.is_empty() || group.iter().any(|(p, _)| p.end > clause.end) {
            return Err("split span");
        }
        residual_into(text, &clause, group, markers, &mut view)?;
        let named = clause_has_named(text, group);
        if is_clear(&view, named) {
            result.extend_from_slice(group);
        } else {
            let class = group
                .iter()
                .try_fold(*kind, |k, (_, other)| resolve(k, *other))?;
            widen_with_locks(text, clause, class, &locks, &mut result)?;
            promoted += 1;
        }
        i = j;
    }
    Ok((merge_with(text, result, resolve)?, promoted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::defense::expand;

    #[test]
    fn expand_clause_matches_linear_expand_including_errors() {
        let text = "Альфа.  Бета!\nГамма";
        let pts = breaks(text);
        let eq = |r: Range<usize>, p: &[usize]| {
            assert_eq!(expand_clause(text, r.clone(), p), expand(text, r, p));
        };
        for range in [0..4, 0..10, 13..21, 23..text.len()] {
            eq(range, &pts);
        }
        eq(2..4, &[0, 0, 10, 10]);
        let bad = [0, 1, text.len()];
        assert_eq!(expand_clause(text, 0..2, &[5, 10]), Err("clause head"));
        assert_eq!(expand_clause(text, 0..12, &[0, 10]), Err("clause tail"));
        assert_eq!(expand_clause(text, 0..1, &bad), Err("bad clause"));
        assert_eq!(expand_clause(text, 1..2, &bad), Err("bad clause"));
    }

    #[test]
    fn armored_locks_merge_overlaps_but_preserve_adjacent_boundaries() {
        let text = concat!(
            "А @P1@P2 {{",
            "ref:x@P3}} [ООО:{{",
            "ref:org_0123abcd}}] конец"
        );
        let locks = ArmoredLocks::scan(text);
        assert!(locks.0.windows(2).all(|w| {
            matches!(w, [a, b] if a.start < a.end && a.end <= b.start && b.start < b.end)
        }));
        assert_eq!(locks.0.len(), 4);
    }
}
