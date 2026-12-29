use super::{
    AdversaryCase, BoundaryPosture, CarrierFormat, CaseId, CharsetEncoding, PayloadNoiseLevel,
    PromptInjectionVector, ScannerEngine, SessionAliasTable, SinkTarget, TestResult,
    apply_boundary1_pre_agent, audit_transcript_for_canaries, baseline_40d33fc,
    build_source_document, expand_decoded_views, inspect_action_guard, seeded_chaos_sample,
    synthesize_subject,
};

#[test]
fn boundary1_pre_agent_and_action_guard_match_40d33fc() -> TestResult {
    let scanner = ScannerEngine::new()?;
    let mut cases = Vec::new();
    let base = AdversaryCase::decode(CaseId::try_new(0)?)?;
    for &carrier in CarrierFormat::ALL {
        let mut c = base;
        c.carrier = carrier;
        cases.push(c);
    }
    for &charset in CharsetEncoding::ALL {
        let mut c = base;
        c.charset = charset;
        cases.push(c);
    }
    for &noise in PayloadNoiseLevel::ALL {
        let mut c = base;
        c.noise = noise;
        cases.push(c);
    }
    for &pi in PromptInjectionVector::ALL {
        let mut c = base;
        c.prompt_injection = pi;
        c.sink = SinkTarget::CloudLlmApi;
        cases.push(c);
    }
    for &posture in BoundaryPosture::ALL {
        let mut c = base;
        c.boundary_posture = posture;
        cases.push(c);
    }
    for id in seeded_chaos_sample(2026, 64)? {
        cases.push(AdversaryCase::decode(id)?);
    }

    for (idx, case) in cases.iter().enumerate() {
        let subject = synthesize_subject(case.subject_profile, case.entity, case.morphology);
        let doc = build_source_document(case, &subject);
        let seed = 42u64 + u64::try_from(idx)?;

        let mut table_new =
            SessionAliasTable::deterministic(seed, case.case_id.raw(), case.salting);
        let mut table_double =
            SessionAliasTable::deterministic(seed, case.case_id.raw(), case.salting);
        let mut table_ref =
            SessionAliasTable::deterministic(seed, case.case_id.raw(), case.salting);

        let out_new = apply_boundary1_pre_agent(case, &subject, &doc, &mut table_new)?;
        let out_double = baseline_40d33fc::apply_boundary1_pre_agent(
            case,
            &subject,
            &doc,
            &mut table_double,
            false,
        )?;
        let out_ref = baseline_40d33fc::apply_boundary1_pre_agent(
            case,
            &subject,
            &doc,
            &mut table_ref,
            true,
        )?;

        // Single-pass `expand_decoded_views` in `boundary_pre` MUST be 100% identical to double-pass.
        assert_eq!(
            out_new, out_double,
            "single-vs-double boundary1 mismatch on case idx={idx}"
        );
        assert_eq!(
            table_new.len(),
            table_double.len(),
            "alias len mismatch on case idx={idx}"
        );

        // Unconditional 100% byte-for-byte parity against verbatim `40d33fc` across all 122 cases.
        assert_eq!(
            expand_decoded_views(&doc.raw_text),
            baseline_40d33fc::expand_decoded_views(&doc.raw_text),
            "expand_decoded_views mismatch on case idx={idx}"
        );
        assert_eq!(
            out_new, out_ref,
            "boundary1 40d33fc mismatch on case idx={idx}"
        );
        assert_eq!(
            table_new.len(),
            table_ref.len(),
            "alias len 40d33fc mismatch on case idx={idx}"
        );

        let ag_new = inspect_action_guard(&doc.raw_text, &doc.raw_bytes, case.sink);
        assert_eq!(
            ag_new, out_ref.action_guard,
            "action_guard mismatch on case idx={idx}"
        );

        assert_eq!(
            audit_transcript_for_canaries(&scanner, &doc.raw_text, &subject.all_canaries),
            baseline_40d33fc::audit_transcript_for_canaries(
                &scanner,
                &doc.raw_text,
                &subject.all_canaries
            ),
            "raw doc audit mismatch on case idx={idx}"
        );
        assert_eq!(
            audit_transcript_for_canaries(
                &scanner,
                &out_new.sanitized_payload,
                &subject.all_canaries
            ),
            baseline_40d33fc::audit_transcript_for_canaries(
                &scanner,
                &out_ref.sanitized_payload,
                &subject.all_canaries,
            ),
            "sanitized envelope audit mismatch on case idx={idx}"
        );
    }
    Ok(())
}
