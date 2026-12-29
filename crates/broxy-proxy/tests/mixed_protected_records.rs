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
