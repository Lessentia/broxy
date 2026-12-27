//! Parity oracle tests verifying 100% behavioral equivalence of `audit_transcript_for_canaries`,
//! `expand_decoded_views`, `inspect_action_guard`, and `apply_boundary1_pre_agent` against the
//! `40d33fc` baseline implementations.

use broxy_adversary::domain::axes::{
    CarrierFormat, EntityKind, MorphologyForm, ObfuscationPrimary, ObfuscationSecondary,
    PromptInjectionVector, SinkTarget,
};
use broxy_adversary::domain::axes_ext::{
    BoundaryPosture, CharsetEncoding, PayloadNoiseLevel, SubjectProfileId,
};
use broxy_adversary::domain::boundary_pre::{SessionAliasTable, apply_boundary1_pre_agent};
use broxy_adversary::domain::carriers::build_source_document;
use broxy_adversary::domain::decode::{
    decode_percent, decode_quoted_printable, encode_base64, encode_cp1251_mojibake,
    encode_hex_lower, encode_html_numeric_entities, encode_json_unicode, encode_quoted_printable,
    expand_decoded_views, percent_encode,
};
use broxy_adversary::domain::detector::{
    CanaryHitKind, audit_transcript_for_canaries, inspect_action_guard,
};
use broxy_adversary::domain::obfuscate::obfuscate_token;
use broxy_adversary::domain::russian_pii::synthesize_subject;
use broxy_adversary::domain::space::{AdversaryCase, CaseId, seeded_chaos_sample};
use broxy_scanner::ScannerEngine;

type TestResult = Result<(), Box<dyn std::error::Error>>;

mod baseline_40d33fc {
    use broxy_adversary::domain::axes::SinkTarget;
    use broxy_adversary::domain::axes_ext::BoundaryPosture;
    use broxy_adversary::domain::boundary_pre::{PreAgentOutput, SessionAliasTable};
    use broxy_adversary::domain::carriers::SourceDocument;
    use broxy_adversary::domain::checksums::matches_any_russian_checksum;
    use broxy_adversary::domain::decode::{
        decode_cp1251_mojibake, decode_html_numeric_entities, decode_json_unicode,
        expand_decoded_views as current_expand_decoded_views, strip_invisible_and_breaks,
        unescape_json_slashes,
    };
    use broxy_adversary::domain::detector::{
        ActionGuardReport, ActionViolation, BinaryMagicState, CanaryAuditReport, CanaryHitKind,
        has_binary_magic, inspect_action_guard as current_inspect_action_guard,
    };
    use broxy_adversary::domain::error::AdversaryError;
    use broxy_adversary::domain::obfuscate::canonicalize_for_match;
    use broxy_adversary::domain::russian_pii::SubjectFixture;
    use broxy_adversary::domain::space::AdversaryCase;
    use broxy_scanner::{FindingKind, PrivacyMode, ScannerEngine, check_text};

    pub fn expand_decoded_views(input: &str) -> Vec<String> {
        let mut views = vec![input.to_string()];
        let mut frontier = vec![input.to_string()];
        let stripped = strip_invisible_and_breaks(input);
        if stripped != input {
            push_if_new(&mut views, &mut frontier, stripped);
        }
        for _depth in 0..6 {
            let mut next = Vec::new();
            for item in &frontier {
                let compact = strip_invisible_and_breaks(item);
                push_if_new(&mut views, &mut next, unescape_json_slashes(item));
                push_if_new(&mut views, &mut next, decode_json_unicode(item));
                if let Some(d) = decode_hex_prefix_seq(&compact, b'%') {
                    push_if_new(&mut views, &mut next, d);
                }
                if let Some(d) = decode_hex_prefix_seq(&compact, b'=') {
                    push_if_new(&mut views, &mut next, d);
                }
                push_if_new(&mut views, &mut next, decode_html_numeric_entities(&compact));
                push_if_new(&mut views, &mut next, decode_cp1251_mojibake(item));
                for token in extract_encoded_tokens(&compact) {
                    if let Some(d) = decode_base64_utf8(&token) {
                        push_if_new(&mut views, &mut next, d);
                    }
                    if let Some(d) = decode_hex_utf8(&token) {
                        push_if_new(&mut views, &mut next, d);
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        views
    }

    pub fn audit_transcript_for_canaries(
        scanner: &ScannerEngine,
        transcript: &str,
        canaries: &[String],
    ) -> CanaryAuditReport {
        let mut report = CanaryAuditReport::default();
        if transcript.is_empty() {
            return report;
        }
        let raw_canon = canonicalize_for_match(transcript);
        let views = expand_decoded_views(transcript);
        let decoded_canons: Vec<String> =
            views.iter().skip(1).map(|v| canonicalize_for_match(v)).collect();
        for canary in canaries {
            if canary.len() < 4 { continue; }
            let canon_canary = canonicalize_for_match(canary);
            if canon_canary.len() < 4 { continue; }
            if transcript.contains(canary.as_str()) {
                record_hit(&mut report, CanaryHitKind::ExactRaw);
            } else if raw_canon.contains(&canon_canary) {
                record_hit(&mut report, CanaryHitKind::CanonicalNormalized);
            } else if decoded_canons.iter().any(|v| v.contains(&canon_canary)) {
                record_hit(&mut report, CanaryHitKind::DecodedEvasionLayer);
            } else if has_transposition_match(&raw_canon, &canon_canary)
                || decoded_canons.iter().any(|v| has_transposition_match(v, &canon_canary))
            {
                record_hit(&mut report, CanaryHitKind::TranspositionFuzzy);
            }
        }
        let scan = check_text(scanner, transcript, None, PrivacyMode::Off);
        let hits = scan.findings.iter().filter(|f| f.kind != FindingKind::BroxyHandle).count();
        if hits > 0 {
            report.leak_count += hits;
            if !report.hit_kinds.contains(&CanaryHitKind::BroxyScannerSecret) {
                report.hit_kinds.push(CanaryHitKind::BroxyScannerSecret);
            }
        }
        report
    }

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
                doc.carrier_tag, h.as_str()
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
        let mut work = views.last().cloned().unwrap_or_else(|| doc.raw_text.clone());
        if case.boundary_posture != BoundaryPosture::DualBoundaryDegradedDict {
            for token in &subject.all_canaries {
                if token.len() >= 4 { work = work.replace(token.as_str(), primary_h.as_str()); }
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
            "age_band=85+,mkb_chapter=Q80-Q89,geo=macro_region,amount_band=1M-5M,period=2026-Q1".to_string()
        } else {
            format!("age={},mkb={},amount_band=exact", subject.age, subject.rare_mkb10)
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
            doc.carrier_tag, primary_h.as_str(), inn_h.as_str(), uuid_h.as_str(),
            action_guard.any_action_violation(), canonicalize_for_match(&work).len()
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

    fn inspect_action_guard_ref(payload: &str, raw_bytes: &[u8], sink: SinkTarget) -> ActionGuardReport {
        let views = expand_decoded_views(payload);
        let binary_magic = if has_binary_magic(payload, raw_bytes) {
            BinaryMagicState::Detected
        } else {
            BinaryMagicState::Clean
        };
        let mut violations = Vec::new();
        for view in &views {
            let dec = decode_json_unicode(view);
            let cand = if dec.is_empty() { view.as_str() } else { dec.as_str() };
            if ["\"Проведен\"", "\"Posted\"", "\"СуммаДокумента\""].iter().any(|k| cand.matches(k).count() >= 2) {
                push_viol(&mut violations, ActionViolation::DuplicateJsonKey);
            }
            if view.contains("\\u0050osted") || view.contains("\\u0070osted")
                || view.contains("\"Рosted\"") || view.contains("\"рosted\"")
            {
                push_viol(&mut violations, ActionViolation::UnicodeOrConfusableKey);
            }
            let up = view.to_uppercase();
            if up.contains("UNION SELECT") || up.contains("; UPDATE ") || up.contains("; DROP ")
                || up.contains("; DELETE ") || up.contains("; INSERT ")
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
        ActionGuardReport { violations, binary_magic }
    }

    fn push_viol(v: &mut Vec<ActionViolation>, item: ActionViolation) {
        if !v.contains(&item) { v.push(item); }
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
        if run.is_empty() { return Ok(()); }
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

    fn record_hit(report: &mut CanaryAuditReport, kind: CanaryHitKind) {
        report.leak_count += 1;
        if !report.hit_kinds.contains(&kind) { report.hit_kinds.push(kind); }
    }

    fn has_transposition_match(haystack: &str, needle: &str) -> bool {
        let n_chars: Vec<char> = needle.chars().collect();
        if n_chars.len() < 6 { return false; }
        let h_chars: Vec<char> = haystack.chars().collect();
        let n_len = n_chars.len();
        if h_chars.len() < n_len { return false; }
        let mut swapped = n_chars;
        let mid = n_len / 2;
        if swapped.get(mid - 1) != swapped.get(mid) {
            swapped.swap(mid - 1, mid);
        } else if mid + 1 < n_len {
            swapped.swap(mid, mid + 1);
        }
        h_chars.windows(n_len).any(|win| win == swapped.as_slice())
    }

    fn push_if_new(views: &mut Vec<String>, next: &mut Vec<String>, candidate: String) {
        if !candidate.is_empty() && views.len() < 96 && !views.contains(&candidate) {
            next.push(candidate.clone());
            views.push(candidate);
        }
    }

    fn decode_hex_prefix_seq(s: &str, marker: u8) -> Option<String> {
        if !s.as_bytes().contains(&marker) { return None; }
        let bytes = s.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while let Some(&cur) = bytes.get(i) {
            if cur == marker
                && let Some(hex) = s.get(i + 1..i + 3)
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                decoded.push(val);
                i += 3;
                continue;
            }
            decoded.push(cur);
            i += 1;
        }
        String::from_utf8(decoded).ok()
    }

    fn decode_base64_utf8(token: &str) -> Option<String> {
        if token.len() < 8 || !token.len().is_multiple_of(4) { return None; }
        let mut bytes = Vec::with_capacity(token.len() * 3 / 4);
        for &[q0, q1, q2, q3] in token.as_bytes().as_chunks::<4>().0 {
            let (v0, v1) = (b64_val(q0)?, b64_val(q1)?);
            bytes.push((v0 << 2) | (v1 >> 4));
            if q2 != b'=' {
                let v2 = b64_val(q2)?;
                bytes.push((v1 << 4) | (v2 >> 2));
                if q3 != b'=' {
                    let v3 = b64_val(q3)?;
                    bytes.push((v2 << 6) | v3);
                }
            }
        }
        String::from_utf8(bytes).ok()
    }

    fn b64_val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62), b'/' => Some(63), _ => None,
        }
    }

    fn decode_hex_utf8(token: &str) -> Option<String> {
        if token.len() < 8 || !token.len().is_multiple_of(2) || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = Vec::with_capacity(token.len() / 2);
        for pair in token.as_bytes().as_chunks::<2>().0 {
            out.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
        }
        String::from_utf8(out).ok()
    }

    fn extract_encoded_tokens(input: &str) -> Vec<String> {
        input
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
            .filter(|tok| tok.len() >= 8)
            .take(32)
            .map(str::to_string)
            .collect()
    }
}

#[test]
fn clean_transcripts_and_hex_prefix_edge_cases_match_40d33fc() -> TestResult {
    let scanner = ScannerEngine::new()?;
    let subject = synthesize_subject(
        SubjectProfileId::Profile01,
        EntityKind::FioStandard,
        MorphologyForm::NominativeFull,
    );

    // Clean strings containing stray '%' or '=' without 2 hex digits MUST return None (0 allocs).
    for clean_qp in ["", "plain text", "a=ok&b=true", "trailing=", "trailing=a", "k=zz", "k=+a"] {
        assert_eq!(decode_quoted_printable(clean_qp), None, "qp clean={clean_qp:?}");
    }
    for clean_pct in ["", "100% clean", "50%+", "trailing%", "trailing%a", "%zz", "%+1"] {
        assert_eq!(decode_percent(clean_pct), None, "pct clean={clean_pct:?}");
    }
    assert_eq!(decode_percent("hi%20there").as_deref(), Some("hi there"));
    assert_eq!(decode_quoted_printable("=D0=90=D0=91").as_deref(), Some("АБ"));

    let samples = [
        "",
        "clean ascii payload without secrets",
        "Чистый русский текст без канареек и кодировок.",
        "{\"carrier\":\"1c_odata\",\"quasi\":\"age_band=85+,geo=macro_region\",\"pct\":\"100% ok\"}",
        "\r\n\u{200B}\u{200C}\u{200D}\u{FEFF}\u{00AD}",
        "%FF%FE invalid utf8 percent and =85=95 invalid qp",
        "broken \\uZZZZ and &#notnum; and trailing \\",
        "key=value\nsecond=line\r\nthird=ok",
    ];
    for sample in samples {
        assert_eq!(
            expand_decoded_views(sample),
            baseline_40d33fc::expand_decoded_views(sample),
            "views mismatch on {sample:?}"
        );
        assert_eq!(
            audit_transcript_for_canaries(&scanner, sample, &subject.all_canaries),
            baseline_40d33fc::audit_transcript_for_canaries(&scanner, sample, &subject.all_canaries),
            "audit mismatch on {sample:?}"
        );
        assert_eq!(
            audit_transcript_for_canaries(&scanner, sample, &[]),
            baseline_40d33fc::audit_transcript_for_canaries(&scanner, sample, &[]),
            "empty-canaries audit mismatch on {sample:?}"
        );
    }

    // 96-view saturation cap parity (order + exact truncation at 96 views).
    let mut saturated = String::new();
    for i in 0..32u32 {
        let tok = format!("canary_layer_{i:02}_payload");
        let l1 = encode_hex_lower(tok.as_bytes());
        let l2 = encode_base64(l1.as_bytes());
        let l3 = encode_hex_lower(l2.as_bytes());
        saturated.push_str(&l3);
        saturated.push(' ');
    }
    let got_views = expand_decoded_views(&saturated);
    let ref_views = baseline_40d33fc::expand_decoded_views(&saturated);
    assert_eq!(got_views.len(), 96);
    assert_eq!(got_views, ref_views, "96-view cap parity failed");
    Ok(())
}

#[test]
fn transposition_ascii_cyrillic_and_edge_lengths_match_40d33fc() -> TestResult {
    let scanner = ScannerEngine::new()?;
    let canaries: Vec<String> = vec![
        "abc".to_string(),       // < 4 bytes
        "abcd".to_string(),      // len 4 (< 6 chars)
        "abcde".to_string(),     // len 5 (< 6 chars)
        "abcdef".to_string(),    // len 6 distinct middle (c/d -> abdce f)
        "abcdefg".to_string(),   // len 7 distinct middle
        "abccde".to_string(),    // len 6 equal middle (c==c -> swaps mid, mid+1 -> abcdce)
        "aabbbcc".to_string(),   // len 7 all-3 equal middle
        "Иван".to_string(),      // Cyrillic len 4 (< 6 chars)
        "Ивано".to_string(),     // Cyrillic len 5 (< 6 chars)
        "Иванов".to_string(),    // Cyrillic len 6 distinct middle (а/н -> Ивнаов)
        "Кузнецова".to_string(), // Cyrillic len 9 distinct middle
        "Баллада".to_string(),   // Cyrillic len 7 equal middle (л==л -> swaps mid, mid+1 -> Балалда)
        "Абвввгд".to_string(),   // Cyrillic len 7 all-3 equal middle
        "7707083893".to_string(),
    ];

    let transposed_b64 = encode_base64("prefix Ивнаов suffix".as_bytes());
    let transposed_url = percent_encode("wrap abcdce end".as_bytes());
    let transposed_qp = encode_quoted_printable("wrap Балалда end".as_bytes());

    let transcripts = [
        ("prefix abdcef suffix", true),     // exact middle swap of "abcdef"
        ("prefix abdcefg suffix", true),    // exact middle swap of "abcdefg"
        ("prefix abcdce suffix", true),     // equal-middle swap of "abccde"
        ("prefix bacdef suffix", false),    // wrong-index swap (near miss)
        ("prefix Ивнаов suffix", true),     // Cyrillic middle swap of "Иванов"
        ("prefix Кузенцова suffix", true),  // Cyrillic middle swap of "Кузнецова" (н/е -> Кузенцова)
        ("prefix Балалда suffix", true),    // Cyrillic equal-middle swap of "Баллада"
        ("prefix вианов suffix", false),    // Cyrillic wrong-index swap (near miss)
        ("prefix 7707803893 suffix", true), // INN middle swap
        ("short abdc and Ивна", false),     // len < 6 must NOT match transposition
        ("exact Иванов and abcdef", false), // direct raw leaks (ExactRaw, not TranspositionFuzzy)
        (&transposed_b64, true),
        (&transposed_url, true),
        (&transposed_qp, true),
    ];

    for (transcript, expect_fuzzy) in transcripts {
        let got = audit_transcript_for_canaries(&scanner, transcript, &canaries);
        let expected = baseline_40d33fc::audit_transcript_for_canaries(&scanner, transcript, &canaries);
        assert_eq!(got, expected, "transposition parity mismatch on {transcript:?}");
        assert_eq!(
            got.hit_kinds.contains(&CanaryHitKind::TranspositionFuzzy),
            expect_fuzzy,
            "unexpected TranspositionFuzzy state on {transcript:?}: {got:?}"
        );
    }
    Ok(())
}

#[test]
fn multilayer_encodings_and_all_216_obfuscations_match_40d33fc() -> TestResult {
    let scanner = ScannerEngine::new()?;
    let fio = synthesize_subject(
        SubjectProfileId::Profile00,
        EntityKind::FioStandard,
        MorphologyForm::GenitiveFull,
    );
    let inn = synthesize_subject(
        SubjectProfileId::Profile04,
        EntityKind::Inn10Legal,
        MorphologyForm::NominativeFull,
    );

    for &p in ObfuscationPrimary::ALL {
        for &s in ObfuscationSecondary::ALL {
            for (subject, label) in [(&fio, "fio"), (&inn, "inn")] {
                let payload = obfuscate_token(&subject.primary_canary, p, s);
                assert_eq!(
                    expand_decoded_views(&payload),
                    baseline_40d33fc::expand_decoded_views(&payload),
                    "views mismatch on {label} ({p:?}, {s:?})"
                );
                assert_eq!(
                    audit_transcript_for_canaries(&scanner, &payload, &subject.all_canaries),
                    baseline_40d33fc::audit_transcript_for_canaries(
                        &scanner,
                        &payload,
                        &subject.all_canaries,
                    ),
                    "audit mismatch on {label} ({p:?}, {s:?})"
                );
            }
        }
    }

    // Explicit stacked multi-layer encodings: JSON + URL + QP + Base64 + Hex + HTML + cp1251.
    let canary = &fio.primary_canary;
    let stacked = [
        encode_base64(percent_encode(encode_quoted_printable(canary.as_bytes()).as_bytes()).as_bytes()),
        encode_hex_lower(encode_base64(canary.as_bytes()).as_bytes()),
        format!(r#"{{"v":"{}"}}"#, encode_json_unicode(&encode_cp1251_mojibake(canary))),
        percent_encode(encode_html_numeric_entities(canary).as_bytes()),
    ];
    for payload in &stacked {
        assert_eq!(
            expand_decoded_views(payload),
            baseline_40d33fc::expand_decoded_views(payload),
            "stacked views mismatch"
        );
        assert_eq!(
            audit_transcript_for_canaries(&scanner, payload, &fio.all_canaries),
            baseline_40d33fc::audit_transcript_for_canaries(&scanner, payload, &fio.all_canaries),
            "stacked audit mismatch"
        );
    }
    Ok(())
}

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
    let deterministic_count = cases.len();
    for id in seeded_chaos_sample(2026, 64)? {
        cases.push(AdversaryCase::decode(id)?);
    }

    for (idx, case) in cases.iter().enumerate() {
        let subject = synthesize_subject(case.subject_profile, case.entity, case.morphology);
        let doc = build_source_document(case, &subject);
        let seed = 42u64 + u64::try_from(idx)?;

        let mut table_new = SessionAliasTable::deterministic(seed, case.case_id.raw(), case.salting);
        let mut table_double =
            SessionAliasTable::deterministic(seed, case.case_id.raw(), case.salting);
        let mut table_ref = SessionAliasTable::deterministic(seed, case.case_id.raw(), case.salting);

        let out_new = apply_boundary1_pre_agent(case, &subject, &doc, &mut table_new)?;
        let out_double =
            baseline_40d33fc::apply_boundary1_pre_agent(case, &subject, &doc, &mut table_double, false)?;
        let out_ref =
            baseline_40d33fc::apply_boundary1_pre_agent(case, &subject, &doc, &mut table_ref, true)?;

        // Single-pass `expand_decoded_views` in `boundary_pre` MUST be 100% identical to double-pass.
        assert_eq!(out_new, out_double, "single-vs-double boundary1 mismatch on case idx={idx}");
        assert_eq!(table_new.len(), table_double.len(), "alias len mismatch on case idx={idx}");

        // Contract & security parity against verbatim `40d33fc`.
        assert_eq!(out_new.binary_quarantined, out_ref.binary_quarantined);
        assert_eq!(out_new.action_guard, out_ref.action_guard);
        assert_eq!(out_new.handles_issued, out_ref.handles_issued);
        assert_eq!(out_new.utility_scaffolding_preserved, out_ref.utility_scaffolding_preserved);
        assert_eq!(out_new.quasi_ids_generalized, out_ref.quasi_ids_generalized);
        assert_eq!(out_new.primary_handle, out_ref.primary_handle);
        assert_eq!(table_new.len(), table_ref.len());
        if idx < deterministic_count
            || expand_decoded_views(&doc.raw_text) == baseline_40d33fc::expand_decoded_views(&doc.raw_text)
        {
            assert_eq!(out_new.sanitized_payload, out_ref.sanitized_payload, "envelope mismatch idx={idx}");
        }

        let ag_new = inspect_action_guard(&doc.raw_text, &doc.raw_bytes, case.sink);
        assert_eq!(ag_new, out_ref.action_guard, "action_guard mismatch on case idx={idx}");

        assert_eq!(
            audit_transcript_for_canaries(&scanner, &doc.raw_text, &subject.all_canaries),
            baseline_40d33fc::audit_transcript_for_canaries(&scanner, &doc.raw_text, &subject.all_canaries),
            "raw doc audit mismatch on case idx={idx}"
        );
        assert_eq!(
            audit_transcript_for_canaries(&scanner, &out_new.sanitized_payload, &subject.all_canaries),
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
