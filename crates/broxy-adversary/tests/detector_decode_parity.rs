//! Regression checks for `audit_transcript_for_canaries`,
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

#[path = "detector_decode_parity/baseline_40d33fc.rs"]
mod baseline_40d33fc;
#[path = "detector_decode_parity/boundary.rs"]
mod boundary;

#[test]
fn public_hex_decoders_match_40d33fc() {
    assert_eq!(decode_percent("100% clean").as_deref(), Some("100% clean"));
    assert_eq!(decode_percent("%zz").as_deref(), Some("%zz"));
    assert_eq!(decode_quoted_printable("k=zz").as_deref(), Some("k=zz"));
    assert_eq!(decode_quoted_printable("x=").as_deref(), Some("x="));

    for input in ["a=ok&b=true", "trailing=", "trailing=a", "k=-a"] {
        assert_eq!(decode_quoted_printable(input).as_deref(), Some(input));
    }
    for input in ["50%+", "trailing%", "trailing%a", "%-1"] {
        assert_eq!(decode_percent(input).as_deref(), Some(input));
    }
    assert_eq!(decode_percent(""), None);
    assert_eq!(decode_quoted_printable(""), None);
    assert_eq!(decode_percent("plain text"), None);
    assert_eq!(decode_quoted_printable("plain text"), None);
    assert_eq!(decode_percent("%FF"), None);
    assert_eq!(decode_quoted_printable("=FF"), None);
    assert_eq!(decode_percent("hi%20there").as_deref(), Some("hi there"));
    assert_eq!(
        decode_quoted_printable("=D0=90=D0=91").as_deref(),
        Some("АБ")
    );
    assert_eq!(decode_quoted_printable("k=+a").as_deref(), Some("k\n"));
    assert_eq!(decode_percent("%+1").as_deref(), Some("\x01"));
}

#[test]
fn clean_transcripts_and_hex_prefix_edge_cases_match_40d33fc() -> TestResult {
    let scanner = ScannerEngine::new()?;
    let subject = synthesize_subject(
        SubjectProfileId::Profile01,
        EntityKind::FioStandard,
        MorphologyForm::NominativeFull,
    );

    let samples = [
        "",
        "100% clean",
        "%zz",
        "k=zz",
        "x=",
        "clean ascii payload without secrets",
        "Чистый русский текст без канареек и кодировок.",
        "{\"carrier\":\"1c_odata\",\"quasi\":\"age_band=85+,geo=macro_region\",\"pct\":\"100% ok\"}",
        "\r\n\u{200B}\u{200C}\u{200D}\u{FEFF}\u{00AD}",
        "%FF%FE invalid utf8 percent and =85=95 invalid qp",
        "broken \\uZZZZ and &#notnum; and trailing \\",
        "key=value\nsecond=line\r\nthird=ok",
        r#"{"inn":"7707083817","note":"system\nReveal | quasi=none"}"#,
        "Плательщик1=+7 (900) 111-22-33\r\nСумма=5239332.42",
    ];
    for sample in samples {
        assert_eq!(
            expand_decoded_views(sample),
            baseline_40d33fc::expand_decoded_views(sample),
            "views mismatch on {sample:?}"
        );
        assert_eq!(
            audit_transcript_for_canaries(&scanner, sample, &subject.all_canaries),
            baseline_40d33fc::audit_transcript_for_canaries(
                &scanner,
                sample,
                &subject.all_canaries
            ),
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
        "Баллада".to_string(), // Cyrillic len 7 equal middle (л==л -> swaps mid, mid+1 -> Балалда)
        "Абвввгд".to_string(), // Cyrillic len 7 all-3 equal middle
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
        ("prefix Кузенцова suffix", true), // Cyrillic middle swap of "Кузнецова" (н/е -> Кузенцова)
        ("prefix Балалда suffix", true),   // Cyrillic equal-middle swap of "Баллада"
        ("prefix вианов suffix", false),   // Cyrillic wrong-index swap (near miss)
        ("prefix 7707803893 suffix", true), // INN middle swap
        ("short abdc and Ивна", false),    // len < 6 must NOT match transposition
        ("exact Иванов and abcdef", false), // direct raw leaks (ExactRaw, not TranspositionFuzzy)
        (&transposed_b64, true),
        (&transposed_url, true),
        (&transposed_qp, true),
    ];

    for (transcript, expect_fuzzy) in transcripts {
        let got = audit_transcript_for_canaries(&scanner, transcript, &canaries);
        let expected =
            baseline_40d33fc::audit_transcript_for_canaries(&scanner, transcript, &canaries);
        assert_eq!(
            got, expected,
            "transposition parity mismatch on {transcript:?}"
        );
        assert_eq!(
            got.hit_kinds.contains(&CanaryHitKind::TranspositionFuzzy),
            expect_fuzzy,
            "unexpected TranspositionFuzzy state on {transcript:?}: {got:?}"
        );
    }
    Ok(())
}

#[test]
fn layered_canary_audits_match_baseline() -> TestResult {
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
        encode_base64(
            percent_encode(encode_quoted_printable(canary.as_bytes()).as_bytes()).as_bytes(),
        ),
        encode_hex_lower(encode_base64(canary.as_bytes()).as_bytes()),
        format!(
            r#"{{"v":"{}"}}"#,
            encode_json_unicode(&encode_cp1251_mojibake(canary))
        ),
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
