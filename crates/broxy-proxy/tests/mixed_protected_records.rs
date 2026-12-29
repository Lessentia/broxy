//! A provider or strict stream must never receive the local recovery fallback.
use broxy_proxy::{
    JsonRecovery, OMITTED_MALFORMED_JSON_LINE, OversizedJsonPolicy, ProxyError, StreamRedactor,
    domain::mixed_json::{is_non_json_text_line, line_starts_with_closing_fragment},
    shell::redaction::Surface,
};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{SessionSalt, Vault, VaultConfig};

const CANARY: &str = "fixtureHidden";
const NOTICE: &str = OMITTED_MALFORMED_JSON_LINE;

fn render(input: &str, width: usize, recovery: JsonRecovery) -> Result<String, ProxyError> {
    let mut redactor = StreamRedactor::new(OversizedJsonPolicy::FailClosed, recovery);
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([41; 32]));
    let mut out = String::new();
    let mut rest = input;
    loop {
        let (head, tail) = rest.split_at(rest.len().min(width));
        out.push_str(&redactor.push(
            (!head.is_empty()).then_some(head),
            &engine,
            &policy,
            &mut vault,
            &mut |v, kind, bytes| v.put(kind, bytes, 1),
            &mut |v, json| Surface::Local.content(&engine, &policy, v, json, 1),
        )?);
        if head.is_empty() {
            return Ok(out);
        }
        rest = tail;
    }
}

#[test]
fn local_stream_checks_protected_keys_and_late_private_fields() -> Result<(), ProxyError> {
    let protected = serde_json::json!({format!("{CANARY}@example.org"): 42}).to_string();
    let valid = serde_json::json!({"token":CANARY}).to_string();
    let late = valid.replacen('{', "{\"elapsed\" NaN, ", 1);
    let malformed = valid.replace('}', ",\"elapsed\":NaN}");
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([42; 32]));
    for record in [protected, late, malformed] {
        let input = format!("[INFO] ready\r\n[WARN] {record}\r\n");
        let expected = format!("[INFO] ready\r\n{NOTICE}\r\n");
        let local =
            Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)?;
        assert!(local.text == expected);
        assert_eq!(local.omitted_lines, 1);
        assert!(
            Surface::Local
                .content(&engine, &policy, &mut vault, &input, 1)
                .is_err()
        );
        assert!(
            Surface::Provider
                .redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)
                .is_err()
        );
        for width in [1, 7, input.len()] {
            let mixed = JsonRecovery::IsolateMixedLines;
            assert!(render(&input, width, mixed)? == expected);
            assert!(render(&input, width, JsonRecovery::Strict).is_err());
            for prefix in [
                "",
                "[true]\n",
                "log\nlet txt = r#\"\n",
                "log\nvalue = '''\n",
            ] {
                let unsafe_input = format!("{prefix}{record}\n");
                assert!(render(&unsafe_input, width, mixed).is_err());
                assert!(
                    Surface::Local
                        .redact_mixed_transcript(&engine, &policy, &mut vault, &unsafe_input, 1)
                        .is_err()
                );
            }
        }
    }
    Ok(())
}

#[test]
fn tags_are_distinct_from_arrays_and_object_members() {
    for line in ["[worker-1] ok", "[10:10:10] compiling", "[1/4] task"] {
        assert!(is_non_json_text_line(line));
    }
    for line in [
        NOTICE,
        "[true] false",
        "[-3] 42",
        "[1,2]",
        "[INFO]",
        "[NaN] 42",
    ] {
        assert!(!is_non_json_text_line(line));
    }
    for member in ["\"field\": 1", "\"field\"  : 1", "\"f\\\"ield\"\t: 42,"] {
        assert!(!is_non_json_text_line(member));
        assert!(line_starts_with_closing_fragment(member));
    }
}

#[test]
fn a_cut_requires_intact_fields_and_no_possible_continuation() -> Result<(), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([43; 32]));
    let good = serde_json::json!({"token":CANARY}).to_string();
    let clipped = good.trim_end_matches('}');
    let input = format!("[WARN] {clipped}\n[INFO] job finished\n");
    let out = Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)?;
    assert!(out.text == format!("{NOTICE}\n[INFO] job finished\n"));
    let complete = format!("report\n[WARN] {clipped}\n}}\n");
    let out = Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &complete, 1)?;
    assert_eq!(out.omitted_lines, 0);
    assert!(!out.text.contains(CANARY));
    for suffix in [
        "",
        "[INFO] finished\n}\n",
        "[INFO] finished\n   ,\n",
        "[INFO] finished\n\"rest\" : 1\n",
    ] {
        let input = format!("report\n[WARN] {clipped}\n{suffix}");
        assert!(
            Surface::Local
                .redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)
                .is_err()
        );
    }
    for opener in ["\u{60}", "'''", "'"] {
        let input = format!("report\n{clipped},\"msg\": {opener}}}\nnext\n{CANARY}\n{opener}\n");
        assert!(
            Surface::Local
                .redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)
                .is_err()
        );
        assert!(render(&input, 3, JsonRecovery::IsolateMixedLines).is_err());
    }
    Ok(())
}

#[test]
fn triple_quotes_survive_isolated_inner_quotes_across_json_gaps() -> Result<(), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([44; 32]));
    let key = "token";
    let bad = format!("{{\"{key}\": NaN}}");
    for quote in ["'", "\""] {
        let triple = quote.repeat(3);
        for inner in [quote.to_owned(), quote.repeat(2)] {
            let input = format!("log\nx = {triple}a{inner}{bad}\n{CANARY}\n{triple}\n");
            let out =
                Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1);
            assert!(out.is_err());
            for width in [1, 7, input.len()] {
                assert!(render(&input, width, JsonRecovery::IsolateMixedLines).is_err());
            }
        }
        let closed = format!("log\nx = {triple}a{quote}{bad}{triple}\n");
        let expected = format!("log\n{NOTICE}\n");
        let local =
            Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &closed, 1)?;
        assert!(local.text == expected);
        assert!(render(&closed, 3, JsonRecovery::IsolateMixedLines)? == expected);
    }
    Ok(())
}

#[test]
fn short_private_keys_are_never_printed_or_renamed() -> Result<(), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([45; 32]));
    for (index, key) in [
        "user Alice",
        "owner bob",
        "tenant Acme",
        "a-imac",
        "a-macbook",
    ]
    .iter()
    .enumerate()
    {
        let doc = serde_json::json!({*key: 1}).to_string();
        let mixed = format!("log\n{doc}\n");
        for surface in [Surface::Local, Surface::Provider] {
            assert!(
                surface
                    .content(&engine, &policy, &mut vault, &doc, 1)
                    .is_err(),
                "case {index}"
            );
            assert!(
                surface
                    .redact_mixed_transcript(&engine, &policy, &mut vault, &doc, 1)
                    .is_err()
            );
        }
        assert!(
            Surface::Provider
                .redact_mixed_transcript(&engine, &policy, &mut vault, &mixed, 1)
                .is_err()
        );
        let expected = format!("log\n{NOTICE}\n");
        let out =
            Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &mixed, 1)?;
        assert!(out.text == expected);
        assert!(render(&mixed, 1, JsonRecovery::IsolateMixedLines)? == expected);
        assert!(render(&mixed, 7, JsonRecovery::Strict).is_err());
    }
    for key in ["user_id", "content", "type", "messages", "well-known"] {
        let doc = serde_json::json!({key: null}).to_string();
        for surface in [Surface::Local, Surface::Provider] {
            assert_eq!(surface.content(&engine, &policy, &mut vault, &doc, 1)?, doc);
        }
    }
    // Null values never need transformation, so this counts key scans only.
    let schema = br#"{"user_id":null,"content":null,"type":null,"messages":null}"#;
    let mut visits = 0;
    let body = broxy_proxy::redact_json_body(schema, &mut |_, field| {
        visits += 1;
        Ok(field.to_owned())
    })?;
    assert_eq!(visits, 0);
    assert_eq!(body, schema);
    Ok(())
}

#[test]
fn nested_damage_does_not_hide_complete_documents_or_later_private_fields() {
    use broxy_proxy::domain::mixed_json::{JsonFrame, json_frame};
    let key = "token";
    let bad = format!("{{\"{key}\": NaN}}");
    // This candidate starts inside a quoted string and has no matching ']'
    // inside the outer frame. Its private-field check must extend past '}'.
    let crossing = format!("{{\"a\" \"[bad\"}}\n\"{key}\":\"{CANARY}\"\n");
    assert!(json_frame(&crossing, true).is_err());
    assert!(matches!(
        json_frame(&crossing, false),
        Ok(JsonFrame::Pending(_))
    ));
    for count in [1, 8, 256, 16_384] {
        let prefix = "{\"a\" ".repeat(count);
        let suffix = "}".repeat(count);
        let outer = format!("{prefix}{suffix}");
        assert!(matches!(json_frame(&outer, true), Ok(JsonFrame::Text)));
        assert!(json_frame(&format!("{outer}{bad}"), true).is_err());
        assert!(json_frame(&format!("{prefix}{bad}{suffix}"), true).is_err());
        let doc = "{\"n\":1}";
        let input = format!("{prefix}{doc}{suffix}");
        let expected = prefix.len()..prefix.len() + doc.len();
        assert!(
            matches!(json_frame(&input, false), Ok(JsonFrame::Complete(span)) if span == expected)
        );
    }
}

#[test]
fn escaped_triple_quotes_and_container_literal_closers_fail_closed() -> Result<(), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([46; 32]));
    let bad = r#"{"token": NaN}"#;
    let cases = [
        format!("log\nx = '''hello\\'''\n{bad}\n{CANARY}\n'''\n"),
        format!("log\nx = \"\"\"hello\\\"\"\"\n{bad}\n{CANARY}\n\"\"\"\n"),
        format!("log\nd = {{\"token\": NaN, \"b\": '''hello\\'''}}\n{CANARY}\n'''}}\n"),
        format!(
            "log\nx = '''a{{\"token\": NaN, \"b\": \"''' + \"\"\"x\"y\"}} \"\"\" ; y = '''\n{CANARY}\n'''\n"
        ),
        format!(
            "log\nx = 'a{{\"token\": NaN, \"b\": \"' + \"\"\"x\"y\"}} \"\"\" ; y = '''\n{CANARY}\n'''\n"
        ),
        format!("log\nx = `a{{\"token\": NaN, \"b\": \"` /* \" }}*/ ; y = `\n{CANARY}\n`\n"),
        format!(
            "log\nlet x = r#\"a{{\"token\": NaN, \"b\": \"x\"\"# /* \" }}*/; let y = r#\"#\n{CANARY}\n\"#;\n"
        ),
        format!(
            "log\nx = \"\"\"a{{\"token\": NaN, \"b\": \"x\"\"\"\"}} ; y = \"\"\"\n{CANARY}\n\"\"\"\n"
        ),
        format!("log\nx = '''a{{\"b\": \"'''\"}} {bad} ; y = '''\n{CANARY}\n'''\n"),
    ];
    for (idx, input) in cases.iter().enumerate() {
        assert!(
            Surface::Local
                .redact_mixed_transcript(&engine, &policy, &mut vault, input, 1)
                .is_err(),
            "local case {idx}"
        );
        for width in [1, 7, input.len()] {
            assert!(
                render(input, width, JsonRecovery::IsolateMixedLines).is_err(),
                "stream case {idx} width {width}"
            );
        }
    }
    let closed = format!("log\nx = '''hello\\\\'''\n{bad}\n");
    let expected = format!("log\nx = '''hello\\\\'''\n{NOTICE}\n");
    assert_eq!(
        Surface::Local
            .redact_mixed_transcript(&engine, &policy, &mut vault, &closed, 1)?
            .text,
        expected
    );
    assert_eq!(
        render(&closed, 3, JsonRecovery::IsolateMixedLines)?,
        expected
    );
    Ok(())
}
