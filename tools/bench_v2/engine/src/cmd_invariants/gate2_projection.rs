//! 6B Gate 2 span projection interface parity checks (orthography, window, reverify,
//! wire, tag) verifying exact kinds, substrings, UTF-8 byte ranges, and armored locks.
use super::{CheckKind, CheckRecord, CheckStatus};
use crate::residual_check::{project_spans_with_prefer, regions_offsets, u8_to_kind};
use broxy_gate2d::domain::{
    reverify::{Markers, structured, structured_local},
    tag::content_offsets,
    window::{chunks, merge, project},
    wire::{Hit, Kind, response},
};
use broxy_proxy::{
    Gate2Decision, Gate2Request, ValidatedGate2Span, domain::gate2_proto::armored_ranges,
    verify_gate2_v1_response,
};
use broxy_ru_pii::{RuEntityKind, domain::orthography::normalize};
use std::ops::Range;

fn verify_hits_exact(
    label: &str,
    raw: &str,
    locked: &[Range<usize>],
    hits: &[Hit],
    expected: &[(&str, Kind)],
    failures: &mut Vec<String>,
) {
    if hits.len() != expected.len() {
        failures.push(format!("{label}: expected {} hits, got {}", expected.len(), hits.len()));
        return;
    }
    for &(exp_sub, exp_kind) in expected {
        let Some(hit) = hits.iter().find(|h| h.substring == exp_sub) else {
            failures.push(format!("{label}: missing expected substring `{exp_sub}`"));
            continue;
        };
        if hit.kind != exp_kind {
            failures.push(format!(
                "{label}: substring `{exp_sub}` expected kind {exp_kind:?}, got {:?}",
                hit.kind
            ));
        }
        let Some(start) = raw.find(exp_sub) else {
            failures.push(format!("{label}: substring `{exp_sub}` not found in raw"));
            continue;
        };
        let end = start + exp_sub.len();
        if !raw.is_char_boundary(start) || !raw.is_char_boundary(end) {
            failures.push(format!("{label}: non-UTF-8 bounds {start}..{end}"));
        }
        if locked.iter().any(|r| r.start < end && start < r.end) {
            failures.push(format!("{label}: span {start}..{end} overlapped armored lock"));
        }
    }
}

fn check_regions_offsets_projection(
    raw: &str,
    locked: &[Range<usize>],
    view: &broxy_ru_pii::domain::orthography::Normalized,
    expected_hits: &[Hit],
    failures: &mut Vec<String>,
) {
    let Some(norm_start) = view.text().find("Иванов") else {
        failures.push("orthography::normalize output missing \"Иванов\"".into());
        return;
    };
    let norm_end = norm_start + "Иванов".len();
    let pieces = vec!["▁".to_owned(), "Иванов".to_owned()];
    let raw_offs = vec![(norm_start, norm_start + 2), (norm_start, norm_end)];
    let cleaned = match content_offsets(&pieces, &raw_offs) {
        Ok(c) => c,
        Err(e) => {
            failures.push(format!("content_offsets failed: {e}"));
            return;
        }
    };
    let mut scores = vec![-10.0_f32; 22];
    if let Some(slot) = scores.get_mut(0) {
        *slot = 10.0;
    }
    if let Some(slot) = scores.get_mut(12) {
        *slot = 10.0;
    }
    let spans = match regions_offsets(view.text(), &cleaned, &scores) {
        Ok(s) => s,
        Err(e) => {
            failures.push(format!("regions_offsets failed: {e}"));
            return;
        }
    };
    let [span] = spans.as_slice() else {
        failures.push(format!("regions_offsets expected 1 span, got {}", spans.len()));
        return;
    };
    let s_start = usize::try_from(span.start_byte);
    let s_end = usize::try_from(span.end_byte);
    if s_start != Ok(norm_start) || s_end != Ok(norm_end) || u8_to_kind(span.kind) != Ok(Kind::Person) {
        failures.push(format!(
            "regions_offsets span mismatch: got {:?}..{:?} kind={}, expected {norm_start}..{norm_end} Person",
            s_start, s_end, span.kind
        ));
    }
    match project_spans_with_prefer(raw, view, &spans) {
        Ok(par_hits) => {
            verify_hits_exact(
                "project_spans_with_prefer",
                raw,
                locked,
                &par_hits,
                &[("Ивa\u{200b}нoв", Kind::Person), ("Ивaнoв", Kind::Person)],
                failures,
            );
            let same = par_hits.len() == expected_hits.len()
                && par_hits
                    .iter()
                    .zip(expected_hits.iter())
                    .all(|(a, b)| a.kind == b.kind && a.substring == b.substring);
            if !same {
                failures.push("project_spans_with_prefer diverged from window::project hits".into());
            }
        }
        Err(e) => failures.push(format!("project_spans_with_prefer failed: {e}")),
    }
}

fn check_window_and_regions_projection(failures: &mut Vec<String>) {
    if chunks(600, 512, 96).is_err() || chunks(1, 512, 96).is_ok() {
        failures.push("window::chunks boundary validation failed".into());
    }
    if merge("АбвЯн", vec![(0..6, Kind::Person), (6..10, Kind::Person)]).is_err()
        || merge("Я", vec![(0..1, Kind::Person)]).is_ok()
    {
        failures.push("window::merge UTF-8 boundary check failed".into());
    }
    let raw = "🟢 Ивa\u{200b}нoв и Ивaнoв @P24";
    let locked = armored_ranges(raw);
    let view = match normalize(raw, &locked) {
        Ok(v) => v,
        Err(e) => {
            failures.push(format!("orthography::normalize failed: {e}"));
            return;
        }
    };
    let hit = Hit { substring: "Иванов".into(), kind: Kind::Person };
    let projected = match project(raw, &view, vec![hit]) {
        Ok(hits) => {
            verify_hits_exact(
                "window::project",
                raw,
                &locked,
                &hits,
                &[("Ивa\u{200b}нoв", Kind::Person), ("Ивaнoв", Kind::Person)],
                failures,
            );
            hits
        }
        Err(e) => {
            failures.push(format!("window::project failed: {e}"));
            return;
        }
    };
    if project(raw, &view, vec![Hit { substring: "24".into(), kind: Kind::Person }]).is_ok() {
        failures.push("window::project failed to reject armored @P24 interior".into());
    }
    check_regions_offsets_projection(raw, &locked, &view, &projected, failures);
}

fn verify_wire_spans_exact(
    text: &str,
    locked: &[Range<usize>],
    spans: &[ValidatedGate2Span],
    expected: &[(usize, usize, RuEntityKind, &str)],
    failures: &mut Vec<String>,
) {
    if spans.len() != expected.len() {
        failures.push(format!(
            "verify_gate2_v1_response expected {} spans, got {}",
            expected.len(),
            spans.len()
        ));
        return;
    }
    for (idx, (span, &(exp_s, exp_e, exp_kind, exp_sub))) in
        spans.iter().zip(expected.iter()).enumerate()
    {
        let slice = text.get(span.start_byte..span.end_byte);
        if span.start_byte != exp_s
            || span.end_byte != exp_e
            || span.kind != exp_kind
            || slice != Some(exp_sub)
            || !text.is_char_boundary(span.start_byte)
            || !text.is_char_boundary(span.end_byte)
        {
            failures.push(format!(
                "wire span[{idx}] mismatch: got ({}..{}, {:?}, {:?}), expected ({exp_s}..{exp_e}, {exp_kind:?}, {exp_sub:?})",
                span.start_byte, span.end_byte, span.kind, slice
            ));
        }
        if locked.iter().any(|r| r.start < span.end_byte && span.start_byte < r.end) {
            failures.push(format!("wire span[{idx}] overlapped armored lock"));
        }
    }
}

fn check_reverify_and_wire_projection(failures: &mut Vec<String>) {
    let rev_text = "Клён отдыхает. фрагмент и тайна";
    let rev_hits = vec![
        Hit { substring: "Клён".into(), kind: Kind::Person },
        Hit { substring: "фрагмент".into(), kind: Kind::Person },
    ];
    match structured_local(rev_text, rev_hits, Markers::Blank, |_, local| local) {
        Ok((out, 1)) => {
            verify_hits_exact(
                "reverify::structured_local",
                rev_text,
                &[],
                &out,
                &[("Клён", Kind::Person), ("фрагмент и тайна", Kind::Person)],
                failures,
            );
        }
        Ok((out, promoted)) => failures.push(format!(
            "reverify::structured_local failed to widen second clause (promoted={promoted}, hits={})",
            out.len()
        )),
        Err(e) => failures.push(format!("reverify::structured_local err: {e}")),
    }

    let lock_text = format!("Ян и Ян Борисов. {}", ["{{", "ref:sec_01234567", "}}"].concat());
    if structured(
        &lock_text,
        vec![Hit { substring: "sec_01234567".into(), kind: Kind::Person }],
        Markers::Codes,
        |_| true,
    )
    .is_ok()
    {
        failures.push("reverify::structured failed to block armored lock interior".into());
    }

    let wire_text = "Ян и Ян @P1";
    let wire_locked = armored_ranges(wire_text);
    let wire_req = Gate2Request::new("proj-1".into(), wire_text.into());
    match response(&wire_req, &[Hit { substring: "Ян".into(), kind: Kind::Person }]) {
        Ok(wire) => match verify_gate2_v1_response("proj-1", &wire_req.text, &wire) {
            Gate2Decision::RedactSpans(spans) => {
                verify_wire_spans_exact(
                    wire_text,
                    &wire_locked,
                    &spans,
                    &[
                        (0, 4, RuEntityKind::PersonName, "Ян"),
                        (8, 12, RuEntityKind::PersonName, "Ян"),
                    ],
                    failures,
                );
            }
            Gate2Decision::Safe => failures.push("verify_gate2_v1_response returned Safe".into()),
            Gate2Decision::FailClosed(reason) => {
                failures.push(format!("verify_gate2_v1_response returned FailClosed({reason})"));
            }
        },
        Err(e) => failures.push(format!("wire::response failed: {e}")),
    }
}

pub(super) fn check_span_projection_interfaces() -> CheckRecord {
    let mut failures = Vec::new();
    check_window_and_regions_projection(&mut failures);
    check_reverify_and_wire_projection(&mut failures);
    CheckRecord::from_failures(
        "rust.6b.gate2_span_projection_interfaces",
        "6B",
        "gate2_span_projection",
        CheckKind::Control,
        CheckStatus::Pass,
        failures,
    )
}
