//! Deterministic RU PII detector orchestrator & non-overlapping interval resolver.

mod anchored;
mod confusable;
pub mod context;
mod email;
pub mod formatted;
mod ip;
pub mod numeric;
mod spoken;

use broxy_vault::iter_handles;

use crate::domain::fields::classify_preserved_value;
use crate::domain::types::DetectedRuSpan;

/// Scans `text` using all deterministic RF checksum & context-aware detectors, skipping
/// existing `{{ref:...}}` handles and whitelisted 1C/VAT/BSL values, and returns sorted,
/// strictly non-overlapping spans.
#[must_use]
pub fn scan_ru_pii(text: &str) -> Vec<DetectedRuSpan> {
    let mut candidates = Vec::new();
    scan_ru_pii_candidates(text, &mut candidates);
    resolve_non_overlapping(text, candidates)
}

/// Appends raw deterministic RF detector candidates to `out` without resolving overlaps.
pub(crate) fn scan_ru_pii_candidates(text: &str, out: &mut Vec<DetectedRuSpan>) {
    anchored::scan(text, out);
    email::scan(text, out);
    spoken::scan(text, out);
    context::scan_context_detectors(text, out);
    numeric::scan_numeric_detectors(text, out);
}

/// Resolves arbitrary overlapping detections deterministically by priority, length, and start,
/// while excluding spans intersecting existing `{{ref:...}}` handles or preserved 1C values.
#[must_use]
pub fn resolve_non_overlapping(
    text: &str,
    mut candidates: Vec<DetectedRuSpan>,
) -> Vec<DetectedRuSpan> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let protected: Vec<(usize, usize)> = iter_handles(text)
        .map(|span| (span.start, span.end))
        .collect();

    candidates.retain(|span| {
        span.start < span.end
            && text.is_char_boundary(span.start)
            && text.is_char_boundary(span.end)
            && !overlaps_any(span.start, span.end, &protected)
            && (span.kind == crate::domain::types::RuEntityKind::BirthDate
                || text
                    .get(span.start..span.end)
                    .is_none_or(|raw| classify_preserved_value(raw).is_none()))
    });

    candidates.sort_by(|a, b| {
        b.kind
            .priority()
            .cmp(&a.kind.priority())
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut chosen: Vec<DetectedRuSpan> = Vec::with_capacity(candidates.len());
    let mut occupied: Vec<(usize, usize)> = Vec::with_capacity(candidates.len());

    for cand in candidates {
        if !overlaps_any(cand.start, cand.end, &occupied) {
            occupied.push((cand.start, cand.end));
            chosen.push(cand);
        }
    }

    chosen.sort_by_key(|s| s.start);
    chosen
}

fn overlaps_any(start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(s, e)| start < e && s < end)
}
