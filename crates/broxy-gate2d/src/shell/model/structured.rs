//! Structured span-preserving ONNX inference helpers for `Model`.

use super::{Deadline, Model, Result};
use crate::domain::{
    canonview::{extend_postal_index_and_particles, normalize_p0_p1, republic_p1_map},
    tag::Policy,
    window::{KindSpan, map_canon_spans, map_normalized_spans, merge_exact_spans, prefer},
    wire::Hit,
};
use broxy_ru_pii::{
    domain::orthography::Normalized, fold_confusable_to_cyrillic, is_invisible, normalize_space,
};
use ort::value::Tensor;
use std::ops::Range;

pub(super) type ChunkWindow = (Vec<i64>, Vec<(usize, usize)>);

fn may_differ_in_canon(text: &str) -> bool {
    let mut has_cyr = false;
    let mut has_non_cyr_confusable = false;
    for ch in text.chars() {
        if republic_p1_map(ch).is_some()
            || is_invisible(ch)
            || normalize_space(ch) != ch
            || matches!(ch, '\u{2014}' | '\u{2013}' | '\u{2011}' | '\u{2010}')
        {
            return true;
        }
        if ch.is_whitespace()
            || matches!(
                ch,
                '.' | ',' | ';' | ':' | '(' | ')' | '[' | ']' | '{' | '}' | '=' | '/' | '\\' | '<'
                    | '>' | '"' | '\'' | '|'
            )
        {
            has_cyr = false;
            has_non_cyr_confusable = false;
            continue;
        }
        if matches!(ch, '\u{0400}'..='\u{052F}') {
            has_cyr = true;
        } else if ch.is_ascii_alphanumeric() || fold_confusable_to_cyrillic(ch).1 {
            has_non_cyr_confusable = true;
        }
        if has_cyr && has_non_cyr_confusable {
            return true;
        }
    }
    false
}

impl Model {
    pub(super) fn timed_structured(
        &mut self,
        text: &str,
        locked: &[Range<usize>],
        view: &Normalized,
        limit: &Deadline,
    ) -> Result<Option<Vec<Hit>>> {
        let Some(view_spans) = self.encoded_structured_spans(view.text(), limit)? else {
            return Ok(None);
        };
        let mut orig_spans = map_normalized_spans(view, view_spans)?;
        let peak0 = self.peak;
        if may_differ_in_canon(text) {
            let canon = normalize_p0_p1(text, locked)?;
            if canon.text() != view.text() {
                self.peak = 0.;
                if let Some(canon_spans) = self.encoded_structured_spans(canon.text(), limit)? {
                    orig_spans.extend(map_canon_spans(&canon, canon_spans)?);
                }
                self.peak = peak0.max(self.peak);
            }
        }
        let combined = merge_exact_spans(text, locked, orig_spans, prefer)?;
        Ok(Some(extend_postal_index_and_particles(
            text, combined, locked,
        )))
    }

    pub(crate) fn encoded_structured_spans(
        &mut self,
        text: &str,
        limit: &Deadline,
    ) -> Result<Option<Vec<KindSpan>>> {
        let enc = self.tokenizer.encode(text, true)?;
        let ids = enc.get_ids();
        let offsets = crate::domain::tag::content_offsets(enc.get_tokens(), enc.get_offsets())?;
        let capacity = self.policy.as_ref().map_or(192, Policy::max_len);
        let chunks = crate::domain::window::chunks(ids.len(), capacity, 96)?;
        let mut spans = Vec::new();
        for range in chunks {
            limit.check()?;
            let (input, pos) = build_chunk_window(ids, &offsets, range)?;
            let Some(out) = self.forward_structured_spans(text, input, &pos, limit)? else {
                return Ok(None);
            };
            spans.extend(out);
        }
        Ok(Some(spans))
    }

    fn forward_structured_spans(
        &mut self,
        text: &str,
        ids: Vec<i64>,
        pos: &[(usize, usize)],
        limit: &Deadline,
    ) -> Result<Option<Vec<KindSpan>>> {
        if self.policy.is_none() {
            return Err("policy required for structured spans".into());
        }
        let length = i64::try_from(ids.len())?;
        let tensor = Tensor::from_array(([1, length], ids))?;
        limit.check()?;
        let outputs = self
            .session
            .run_with_options(ort::inputs![tensor], &limit.options)?;
        limit.check()?;
        let (shape, scores) = outputs
            .get("logits")
            .ok_or("missing logits")?
            .try_extract_tensor::<f32>()?;
        let (risk_shape, risk) = outputs
            .get("risk")
            .ok_or("missing risk")?
            .try_extract_tensor::<f32>()?;
        if **shape != [1, length, 11] || **risk_shape != [1, 2] {
            return Err("invalid classifier output".into());
        }
        let [clean, positive] = risk else {
            return Err("risk width".into());
        };
        if !positive.is_finite() || !clean.is_finite() {
            return Err("bad risk".into());
        }
        self.peak = self.peak.max(1. / (1. + (clean - positive).exp()));
        let path = crate::domain::adjudicate::viterbi(scores, pos)?;
        Ok(Some(crate::domain::tag::region_spans(text, pos, &path)?))
    }
}

pub(super) fn build_chunk_window(
    ids: &[u32],
    offsets: &[(usize, usize)],
    range: Range<usize>,
) -> Result<ChunkWindow> {
    let begin = i64::from(*ids.first().ok_or("no BOS")?);
    let end = i64::from(*ids.last().ok_or("no EOS")?);
    let mut input = Vec::with_capacity(range.len() + 2);
    input.push(begin);
    input.extend(
        ids.get(range.clone())
            .ok_or("token window")?
            .iter()
            .copied()
            .map(i64::from),
    );
    input.push(end);
    let mut pos = Vec::with_capacity(input.len());
    pos.push((0, 0));
    pos.extend_from_slice(offsets.get(range).ok_or("offset window")?);
    pos.push((0, 0));
    Ok((input, pos))
}
