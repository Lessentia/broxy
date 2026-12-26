//! Selective-P3 dual-view transliteration probe and strict `F => Base never called` cascade flow.

#[cfg(test)]
mod tests;

use super::super::{Deadline, Hit, Member, Result, Variant};
use crate::domain::{
    adjudicate::{Context, Genre, strictest},
    calibration::Observation,
    canonview::{build_p3_translit_view, detect_p3_structured_hits, select_translit_hits},
    cascade::{CascadeConfig, CascadeDecision, SmallSummary, evaluate_fast_exit},
    window::{KindSpan, merge_with, prefer},
};
use std::ops::Range;

/// Distinguishes whether `Base` was invoked during P3 probing (even if P3 yielded zero hits).
pub(super) enum P3Outcome {
    BaseUnused,
    BaseCalled(Vec<Hit>),
}

/// Cascade control-flow result enforcing `FastSafe` (`b'F'`) ONLY when `Base` was never called.
pub(super) enum CascadeStep {
    FastSafe,
    Evaluated {
        observation: Observation,
        hits: Vec<Hit>,
    },
}

/// Narrow execution boundary for `Small` and `Base` encoders so cascade control flow is
/// empirically verified with exact invocation counts without duplicating production logic.
pub(super) trait CascadeModels {
    fn run_small(&mut self, text: &str) -> Result<(Vec<Hit>, f32)>;
    fn run_small_spans(&mut self, text: &str) -> Result<(Vec<KindSpan>, f32)>;
    fn run_base(&mut self, text: &str) -> Result<(Vec<Hit>, f32)>;
    fn run_base_spans(&mut self, text: &str) -> Result<(Vec<KindSpan>, f32)>;
    fn check_deadline(&self) -> Result<()>;
    fn has_translit_budget(&self) -> bool;
}

impl CascadeModels for (&mut [Member], &Deadline) {
    fn run_small(&mut self, text: &str) -> Result<(Vec<Hit>, f32)> {
        let small = self.0.first_mut().ok_or("missing small model")?;
        let hits = small
            .model
            .timed(text, None, Variant::Structured, self.1)?
            .ok_or("missing model reply")?;
        Ok((hits, small.model.peak))
    }

    fn run_small_spans(&mut self, text: &str) -> Result<(Vec<KindSpan>, f32)> {
        let small = self.0.first_mut().ok_or("missing small model")?;
        let spans = small
            .model
            .raw_structured_spans(text, self.1)?
            .unwrap_or_default();
        Ok((spans, small.model.peak))
    }

    fn run_base(&mut self, text: &str) -> Result<(Vec<Hit>, f32)> {
        let base = self.0.get_mut(1).ok_or("missing base model")?;
        let hits = base
            .model
            .timed(text, None, Variant::Structured, self.1)?
            .ok_or("missing model reply")?;
        Ok((hits, base.model.peak))
    }

    fn run_base_spans(&mut self, text: &str) -> Result<(Vec<KindSpan>, f32)> {
        let base = self.0.get_mut(1).ok_or("missing base model")?;
        let spans = base
            .model
            .raw_structured_spans(text, self.1)?
            .unwrap_or_default();
        Ok((spans, base.model.peak))
    }

    fn check_deadline(&self) -> Result<()> {
        self.1.check()
    }

    fn has_translit_budget(&self) -> bool {
        self.1
            .until
            .saturating_duration_since(std::time::Instant::now())
            >= std::time::Duration::from_millis(500)
    }
}

/// Probes non-code Latin proper-name pairs via Cyrillic transliteration on `Small` then `Base`,
/// never dropping the fact that `Base` was invoked when confirmation fails.
fn probe_translit<M: CascadeModels + ?Sized>(
    models: &mut M,
    text: &str,
    genre: Genre,
    locked: &[Range<usize>],
) -> Result<P3Outcome> {
    if !models.has_translit_budget() {
        return Ok(P3Outcome::BaseUnused);
    }
    let Some(view) = build_p3_translit_view(text, genre, locked) else {
        return Ok(P3Outcome::BaseUnused);
    };
    let (s_spans, p_small) = models.run_small_spans(&view.cyrillic_text)?;
    models.check_deadline()?;
    if (p_small < 0.25 && s_spans.is_empty()) || !models.has_translit_budget() {
        return Ok(P3Outcome::BaseUnused);
    }
    let (b_spans, p_base) = models.run_base_spans(&view.cyrillic_text)?;
    models.check_deadline()?;
    let confirmed = (p_base >= 0.50 && (!s_spans.is_empty() || !b_spans.is_empty()))
        || (!s_spans.is_empty() && !b_spans.is_empty());
    if !confirmed {
        return Ok(P3Outcome::BaseCalled(Vec::new()));
    }
    let hits = select_translit_hits(&view, locked, &s_spans, &b_spans)?;
    Ok(P3Outcome::BaseCalled(hits))
}

/// Runs the production Cascade step enforcing the invariant `FastSafe => Base invoked 0 times`.
pub(super) fn execute_cascade<M: CascadeModels + ?Sized>(
    models: &mut M,
    text: &str,
    prior_view_text: &str,
    ctx: Context,
    cascade_cfg: &CascadeConfig,
    locked: &[Range<usize>],
) -> Result<CascadeStep> {
    let mut p3_hits = detect_p3_structured_hits(text, locked);
    let (mut small_hits, peak_small) = models.run_small(text)?;
    models.check_deadline()?;
    let p3_outcome = if p3_hits.is_empty() {
        probe_translit(models, text, ctx.genre, locked)?
    } else {
        P3Outcome::BaseUnused
    };
    let base_already_called = match p3_outcome {
        P3Outcome::BaseUnused => false,
        P3Outcome::BaseCalled(hits) => {
            p3_hits = hits;
            true
        }
    };
    if !p3_hits.is_empty() {
        small_hits = merge_hits_in_text(text, locked, small_hits, &p3_hits)?;
    }
    let fast_probe = SmallSummary {
        ctx,
        peak_small,
        small_hits_empty: small_hits.is_empty(),
        session_escalate: false,
    };
    if !base_already_called
        && evaluate_fast_exit(prior_view_text, fast_probe, cascade_cfg) == CascadeDecision::FastSafe
    {
        models.check_deadline()?;
        return Ok(CascadeStep::FastSafe);
    }
    let (base_hits, raw_peak_base) = models.run_base(text)?;
    let peak_base = if p3_hits.is_empty() {
        raw_peak_base
    } else {
        raw_peak_base.max(0.99)
    };
    models.check_deadline()?;
    let small_kind = small_hits.iter().map(|x| x.kind).reduce(strictest);
    let base_kind = base_hits
        .iter()
        .chain(&p3_hits)
        .map(|x| x.kind)
        .reduce(strictest);
    let mut hits = small_hits;
    hits.extend(base_hits);
    hits.extend(p3_hits);
    Ok(CascadeStep::Evaluated {
        observation: Observation {
            ctx,
            peaks: [peak_small, peak_base],
            kinds: [small_kind, base_kind],
        },
        hits,
    })
}

/// Merges hit lists in `text` while excluding armored lock ranges.
fn merge_hits_in_text(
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
