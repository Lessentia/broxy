//! 6B Gate 2 span projection interface parity checks (orthography, window, reverify, wire, tag).
use super::{CheckKind, CheckRecord, CheckStatus};
use crate::residual_check::{project_spans_with_prefer, regions_offsets};
use broxy_gate2d::domain::{
    reverify::{Markers, structured, structured_local},
    tag::content_offsets,
    window::{chunks, merge, project},
    wire::{Hit, Kind, response},
};
use broxy_proxy::{Gate2Decision, Gate2Request, domain::gate2_proto::armored_ranges, verify_gate2_v1_response};
use broxy_ru_pii::domain::orthography::normalize;

fn check_regions_offsets_projection(
    raw: &str,
    view: &broxy_ru_pii::domain::orthography::Normalized,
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
    match regions_offsets(view.text(), &cleaned, &scores)
        .and_then(|spans| project_spans_with_prefer(raw, view, &spans))
    {
        Ok(par_hits) if par_hits.len() == 2 => {}
        Ok(par_hits) => failures.push(format!(
            "regions_offsets/project_spans_with_prefer expected 2 hits, got {}",
            par_hits.len()
        )),
        Err(e) => failures.push(format!("regions_offsets projection failed: {e}")),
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
    match project(raw, &view, vec![hit]) {
        Ok(hits) => {
            let expected = ["Ивa\u{200b}нoв", "Ивaнoв"];
            if hits.len() != 2 || !expected.iter().all(|e| hits.iter().any(|h| h.substring == *e)) {
                failures.push(format!("window::project mismatch: got {} hits", hits.len()));
            }
        }
        Err(e) => failures.push(format!("window::project failed: {e}")),
    }
    if project(raw, &view, vec![Hit { substring: "24".into(), kind: Kind::Person }]).is_ok() {
        failures.push("window::project failed to reject armored @P24 interior".into());
    }
    check_regions_offsets_projection(raw, &view, failures);
}

fn check_reverify_and_wire_projection(failures: &mut Vec<String>) {
    let rev_text = "Клён отдыхает. фрагмент и тайна";
    let rev_hits = vec![
        Hit { substring: "Клён".into(), kind: Kind::Person },
        Hit { substring: "фрагмент".into(), kind: Kind::Person },
    ];
    match structured_local(rev_text, rev_hits, Markers::Blank, |_, local| local) {
        Ok((out, promoted))
            if promoted == 1 && out.iter().any(|h| h.substring == "фрагмент и тайна") => {}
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

    let wire_req = Gate2Request::new("proj-1".into(), "Ян и Ян @P1".into());
    match response(&wire_req, &[Hit { substring: "Ян".into(), kind: Kind::Person }]) {
        Ok(wire) => match verify_gate2_v1_response("proj-1", &wire_req.text, &wire) {
            Gate2Decision::RedactSpans(spans) if spans.len() == 2 => {}
            Gate2Decision::RedactSpans(spans) => failures.push(format!(
                "verify_gate2_v1_response repeat closure expected 2 spans, got {}",
                spans.len()
            )),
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
