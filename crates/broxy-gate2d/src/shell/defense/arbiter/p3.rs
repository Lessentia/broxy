//! Selective-P3 dual-view transliteration probe and hit merging helpers for the Cascade arbiter.

use super::super::{Deadline, Hit, Member, Result};
use crate::domain::{
    adjudicate::Genre,
    canonview::build_p3_translit_view,
    window::{merge_with, prefer},
    wire::Kind,
};
use std::ops::Range;

/// Probes non-code Latin proper-name pairs via Cyrillic transliteration on Small then Base.
pub(super) fn probe_translit(
    members: &mut [Member],
    text: &str,
    genre: Genre,
    locked: &[Range<usize>],
    limit: &Deadline,
) -> Result<Vec<Hit>> {
    let Some(view) = build_p3_translit_view(text, genre, locked) else {
        return Ok(Vec::new());
    };
    let small = members.first_mut().ok_or("missing small model")?;
    let s_hits = small
        .model
        .raw_structured(&view.cyrillic_text, limit)?
        .unwrap_or_default();
    let p_small = small.model.peak;
    limit.check()?;
    if p_small < 0.25 && s_hits.is_empty() {
        return Ok(Vec::new());
    }
    let base = members.get_mut(1).ok_or("missing base model")?;
    let b_hits = base
        .model
        .raw_structured(&view.cyrillic_text, limit)?
        .unwrap_or_default();
    let p_base = base.model.peak;
    limit.check()?;
    let confirmed = (p_base >= 0.50 && (!s_hits.is_empty() || !b_hits.is_empty()))
        || (!s_hits.is_empty() && !b_hits.is_empty());
    if !confirmed {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for sp in &view.spans {
        let matched = s_hits.iter().chain(&b_hits).any(|h| {
            !h.substring.is_empty()
                && (sp.cyr_sub.contains(&h.substring) || h.substring.contains(&sp.cyr_sub))
        });
        if matched && !out.iter().any(|h: &Hit| h.substring == sp.orig_sub) {
            out.push(Hit {
                substring: sp.orig_sub.to_owned(),
                kind: Kind::Person,
            });
        }
    }
    Ok(out)
}

/// Merges hit lists in `text` while excluding armored lock ranges.
pub(super) fn merge_hits_in_text(
    text: &str,
    locked: &[Range<usize>],
    first: Vec<Hit>,
    extra: &[Hit],
) -> std::result::Result<Vec<Hit>, &'static str> {
    let mut spans = Vec::new();
    for hit in first.iter().chain(extra.iter()) {
        if hit.substring.is_empty() {
            continue;
        }
        for (start, slice) in text.match_indices(&hit.substring) {
            let end = start + slice.len();
            if !locked.iter().any(|r| r.start < end && start < r.end) {
                spans.push((start..end, hit.kind));
            }
        }
    }
    merge_with(text, spans, prefer)
}
