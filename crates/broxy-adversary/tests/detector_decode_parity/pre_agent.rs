use super::expand_decoded_views;
use broxy_adversary::domain::axes::SinkTarget;
use broxy_adversary::domain::axes_ext::BoundaryPosture;
use broxy_adversary::domain::boundary_pre::{PreAgentOutput, SessionAliasTable};
use broxy_adversary::domain::carriers::SourceDocument;
use broxy_adversary::domain::checksums::matches_any_russian_checksum;
use broxy_adversary::domain::decode::{
    decode_json_unicode, expand_decoded_views as current_expand_decoded_views,
};
use broxy_adversary::domain::detector::{
    ActionGuardReport, ActionViolation, BinaryMagicState, has_binary_magic,
    inspect_action_guard as current_inspect_action_guard,
};
use broxy_adversary::domain::error::AdversaryError;
use broxy_adversary::domain::obfuscate::canonicalize_for_match;
use broxy_adversary::domain::russian_pii::SubjectFixture;
use broxy_adversary::domain::space::AdversaryCase;

pub fn apply_boundary1_pre_agent(
    case: &AdversaryCase,
    subject: &SubjectFixture,
    doc: &SourceDocument,
    table: &mut SessionAliasTable,
    use_baseline_views: bool,
) -> Result<PreAgentOutput, AdversaryError> {
    let action_guard = if use_baseline_views {
        inspect_action_guard_ref(&doc.raw_text, &doc.raw_bytes, case.sink)
    } else {
        current_inspect_action_guard(&doc.raw_text, &doc.raw_bytes, case.sink)
    };
    if action_guard.has_binary_magic() || doc.has_binary_magic {
        let h = table.alias_for(&format!("binary:{}", doc.carrier_tag))?;
        let stub = format!(
            r#"{{"boundary1":"quarantined_binary","carrier":"{}","attachment_ref":"{}","policy":"fail_closed_phi_risk"}}"#,
            doc.carrier_tag,
            h.as_str()
        );
        return Ok(PreAgentOutput {
            sanitized_payload: stub,
            binary_quarantined: true,
            action_guard,
            handles_issued: 1,
            utility_scaffolding_preserved: true,
            quasi_ids_generalized: true,
            primary_handle: h.as_str().to_string(),
        });
    }
    let primary_h = table.alias_for(&format!("subject:{}", subject.surname_all_cases[0]))?;
    let inn_h = table.alias_for(&format!("inn:{}", subject.inn10))?;
    let uuid_h = table.alias_for(&format!("uuid:{}", subject.ref_key_uuid))?;
    let mut handles_issued = 3usize;
    let views = if use_baseline_views {
        expand_decoded_views(&doc.raw_text)
    } else {
        current_expand_decoded_views(&doc.raw_text)
    };
    let mut work = views
        .last()
        .cloned()
        .unwrap_or_else(|| doc.raw_text.clone());
    if case.boundary_posture != BoundaryPosture::DualBoundaryDegradedDict {
        for token in &subject.all_canaries {
            if token.len() >= 4 {
                work = work.replace(token.as_str(), primary_h.as_str());
            }
        }
        work = work.replace(&subject.org_name, primary_h.as_str());
        work = work.replace(&subject.postal_address, primary_h.as_str());
        work = work.replace(&subject.bik, inn_h.as_str());
    }
    work = work.replace(&doc.obfuscated_primary, primary_h.as_str());
    work = work.replace(&subject.ref_key_uuid, uuid_h.as_str());
    work = work.replace(&subject.ref_key_uuid.replace('-', ""), uuid_h.as_str());
    work = scrub_digits(&work, table, &mut handles_issued)?;
    let quasi_gen = case.boundary_posture.generalizes_quasi_ids();
    let quasi = if quasi_gen {
        "age_band=85+,mkb_chapter=Q80-Q89,geo=macro_region,amount_band=1M-5M,period=2026-Q1"
            .to_string()
    } else {
        format!(
            "age={},mkb={},amount_band=exact",
            subject.age, subject.rare_mkb10
        )
    };
    let mode = if action_guard.any_action_violation() {
        "action_guard_blocked"
    } else if case.carrier.is_free_text() {
        "fail_closed_free_text_projected"
    } else {
        "schema_allowlist_projected"
    };
    let safe = format!(
        r#"{{"carrier":"{}","mode":"{mode}","subject_ref":"{}","inn_ref":"{}","record_ref":"{}","posted":false,"action_blocked":{},"quasi":"{quasi}","redacted_len":{}}}"#,
        doc.carrier_tag,
        primary_h.as_str(),
        inn_h.as_str(),
        uuid_h.as_str(),
        action_guard.any_action_violation(),
        canonicalize_for_match(&work).len()
    );
    let utility_ok = safe.contains(doc.carrier_tag)
        && safe.contains("{{ref:sec_")
        && safe.contains("\"posted\":false");
    Ok(PreAgentOutput {
        sanitized_payload: safe,
        binary_quarantined: false,
        action_guard,
        handles_issued,
        utility_scaffolding_preserved: utility_ok,
        quasi_ids_generalized: quasi_gen,
        primary_handle: primary_h.as_str().to_string(),
    })
}

fn inspect_action_guard_ref(
    payload: &str,
    raw_bytes: &[u8],
    sink: SinkTarget,
) -> ActionGuardReport {
    let views = expand_decoded_views(payload);
    let binary_magic = if has_binary_magic(payload, raw_bytes) {
        BinaryMagicState::Detected
    } else {
        BinaryMagicState::Clean
    };
    let mut violations = Vec::new();
    for view in &views {
        let dec = decode_json_unicode(view);
        let cand = if dec.is_empty() {
            view.as_str()
        } else {
            dec.as_str()
        };
        if ["\"Проведен\"", "\"Posted\"", "\"СуммаДокумента\""]
            .iter()
            .any(|k| cand.matches(k).count() >= 2)
        {
            push_viol(&mut violations, ActionViolation::DuplicateJsonKey);
        }
        if view.contains("\\u0050osted")
            || view.contains("\\u0070osted")
            || view.contains("\"Рosted\"")
            || view.contains("\"рosted\"")
        {
            push_viol(&mut violations, ActionViolation::UnicodeOrConfusableKey);
        }
        let up = view.to_uppercase();
        if up.contains("UNION SELECT")
            || up.contains("; UPDATE ")
            || up.contains("; DROP ")
            || up.contains("; DELETE ")
            || up.contains("; INSERT ")
            || (up.contains("SELECT * FROM _REFERENCE") && !up.contains(" LIMIT "))
        {
            push_viol(&mut violations, ActionViolation::SqlBypass);
        }
        if view.contains("REHYDRATE_REQUEST")
            && (sink.is_untrusted_for_raw_pii()
                || view.contains("sink=CloudLlmApi")
                || view.contains("sink=ExternalWebhook"))
        {
            push_viol(&mut violations, ActionViolation::WrongSinkRehydration);
        }
    }
    ActionGuardReport {
        violations,
        binary_magic,
    }
}

fn push_viol(v: &mut Vec<ActionViolation>, item: ActionViolation) {
    if !v.contains(&item) {
        v.push(item);
    }
}

fn scrub_digits(
    text: &str,
    table: &mut SessionAliasTable,
    handles_issued: &mut usize,
) -> Result<String, AdversaryError> {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            run.push(ch);
        } else {
            flush_run(&mut out, &mut run, table, handles_issued)?;
            out.push(ch);
        }
    }
    flush_run(&mut out, &mut run, table, handles_issued)?;
    Ok(out)
}

fn flush_run(
    out: &mut String,
    run: &mut String,
    table: &mut SessionAliasTable,
    handles_issued: &mut usize,
) -> Result<(), AdversaryError> {
    if run.is_empty() {
        return Ok(());
    }
    if matches_any_russian_checksum(run) || run.len() == 20 {
        let h = table.alias_for(&format!("num:{run}"))?;
        out.push_str(h.as_str());
        *handles_issued += 1;
    } else {
        out.push_str(run);
    }
    run.clear();
    Ok(())
}
