//! Equivalence, stress, StreamMode transition, and anti-DoS tests for PR-10WH-02
//! (`StreamRedactor` plain-line batching and O(N) `json_frame`).

use std::error::Error;
use std::fmt::Write as _;

use broxy_proxy::{
    JsonRecovery, OMITTED_MALFORMED_JSON_LINE, OversizedJsonPolicy, ProxyError, StreamRedactor,
    shell::redaction::{JsonFrame, Surface, json_frame},
};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{SessionSalt, Vault, VaultConfig};

const FACT_A: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
const FACT_B: &str = "src/main.rs:99:5: error[E0599]: no method named `seal` found\n";
const SECRET_MARKER: &str = "SYNTHETIC_BATCH_SECRET_VALUE_987654";

enum Partition {
    FixedBytes(usize),
    LineByLine,
    Whole,
}

fn run_with_partition(
    input: &str,
    partition: Partition,
    oversized: OversizedJsonPolicy,
) -> Result<(String, usize), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([31; 32]));
    let mut redactor = StreamRedactor::new(oversized, JsonRecovery::IsolateMixedLines);
    let mut out = String::new();

    match partition {
        Partition::Whole => {
            out.push_str(&push_chunk(&mut redactor, Some(input), &engine, &policy, &mut vault)?);
        }
        Partition::LineByLine => {
            for line in input.split_inclusive('\n') {
                out.push_str(&push_chunk(&mut redactor, Some(line), &engine, &policy, &mut vault)?);
            }
        }
        Partition::FixedBytes(chunk_size) => {
            let mut pos = 0usize;
            while pos < input.len() {
                let mut end = (pos + chunk_size).min(input.len());
                while end < input.len() && !input.is_char_boundary(end) {
                    end += 1;
                }
                let chunk = input.get(pos..end).unwrap_or("");
                out.push_str(&push_chunk(&mut redactor, Some(chunk), &engine, &policy, &mut vault)?);
                pos = end;
            }
        }
    }
    out.push_str(&push_chunk(&mut redactor, None, &engine, &policy, &mut vault)?);
    Ok((out, redactor.omitted_lines()))
}

fn push_chunk(
    redactor: &mut StreamRedactor,
    chunk: Option<&str>,
    engine: &ScannerEngine,
    policy: &ScanPolicy,
    vault: &mut Vault,
) -> Result<String, ProxyError> {
    redactor.push(
        chunk,
        engine,
        policy,
        vault,
        &mut |v, kind, bytes| v.put(kind, bytes, 1),
        &mut |v, json| Surface::Local.content(engine, policy, v, json, 1),
    )
}

fn assert_chunk_invariant(input: &str, oversized: OversizedJsonPolicy) -> Result<(String, usize), Box<dyn Error>> {
    let reference = run_with_partition(input, Partition::LineByLine, oversized)?;
    for (label, part) in [
        ("1B", Partition::FixedBytes(1)),
        ("17B", Partition::FixedBytes(17)),
        ("4KiB", Partition::FixedBytes(4096)),
        ("whole", Partition::Whole),
    ] {
        let got = run_with_partition(input, part, oversized)?;
        assert_eq!(got.1, reference.1, "omitted_lines mismatch for {label}");
        assert_eq!(got.0, reference.0, "wire output mismatch for {label}");
    }
    Ok(reference)
}

#[test]
fn chunk_invariance_mixed_ansi_json_broken_pem_quotes_pending_and_oversized()
-> Result<(), Box<dyn Error>> {
    let dashes = "-".repeat(5);
    let pem_begin = format!("{dashes}BEGIN PRIVATE KEY{dashes}");
    let pem_end = format!("{dashes}END PRIVATE KEY{dashes}");
    let tok_key = "token";
    let valid_json = serde_json::json!({tok_key: SECRET_MARKER, "status": 200}).to_string();
    let broken_json = serde_json::json!({tok_key: serde_json::Value::Null, "secret": SECRET_MARKER})
        .to_string()
        .replace("null", "NaN");

    let mut payload = String::new();
    payload.push_str("\x1b[31m");
    payload.push_str(FACT_A);
    payload.push_str("\x1b[0m");

    // Thousands of Plain ANSI-colored lines with `[INFO]` tags and braces `{ok}`.
    for i in 0..2_500usize {
        let _ = writeln!(
            payload,
            "\x1b[32m[INFO]\x1b[0m worker={i} step={{ok}} elapsed_ms=1"
        );
    }

    // Inline valid JSON with secret.
    let _ = writeln!(payload, "[INFO] response {valid_json} done");

    // Self-contained broken JSON line (isolated into omission marker).
    let _ = writeln!(payload, "[WARN] dump {broken_json}");

    // Plain lines after omission, then multi-line PEM private key followed by inline JSON.
    for i in 0..50usize {
        let _ = writeln!(payload, "[INFO] post-omission row {i}");
    }
    let pem_body_line = "SYNTHETIC_PEM_FIXTURE_BODY_ROW_01";
    let _ = writeln!(payload, "{pem_begin}");
    let _ = writeln!(payload, "{pem_body_line}");
    let _ = writeln!(payload, "inline_inside_pem {valid_json}");
    let _ = writeln!(payload, "{pem_end}");
    let _ = writeln!(payload, "[INFO] after-pem {valid_json}");

    // Open and closed multiline quotes (backtick template & Rust raw string) with plain lines.
    payload.push_str("const msg = `open template\nplain inside template\nclosed`;\n");
    payload.push_str("let raw = r#\"open raw\nplain inside raw\nclosed\"#;\n");

    // Pending multi-line JSON spanning a line boundary.
    let _ = writeln!(payload, "record {{\"{tok_key}\":");
    let _ = writeln!(payload, "  \"{SECRET_MARKER}\", \"ok\": true}} tail");

    // Oversized plain line (> 64 KiB MAX_RECOVERY_LINE_BYTES) transitioning to Strict and back.
    payload.push_str("[INFO] ");
    payload.push_str(&"ordinary_log_token ".repeat(4_000));
    payload.push('\n');

    // Trailing Plain block with second diagnostic fact.
    for i in 0..500usize {
        let _ = writeln!(payload, "[INFO] tail row {i}");
    }
    payload.push_str(FACT_B);

    let (out, omitted) = assert_chunk_invariant(&payload, OversizedJsonPolicy::FailClosed)?;
    assert_eq!(omitted, 1);
    assert!(out.contains("E0308"), "missing FACT_A");
    assert!(out.contains("E0599"), "missing FACT_B");
    assert!(out.contains(OMITTED_MALFORMED_JSON_LINE), "missing omission marker");
    assert!(out.contains("{{ref:sec_"), "missing redacted secret handle");
    assert!(out.contains("{{ref:pem_"), "missing redacted PEM handle");
    assert!(!out.contains(SECRET_MARKER), "secret leaked in output");
    assert!(!out.contains(pem_body_line), "PEM body leaked");
    Ok(())
}

#[test]
fn chunk_invariance_stream_mode_transitions_oversized_token_and_multiline_identity()
-> Result<(), Box<dyn Error>> {
    // 1) Single > 4 KiB Plain line ending mid-FRAME triggers DrainingOversizedToken
    //    followed immediately by JSON on the next line.
    let pwd_key = "password";
    let tok_key = "token";
    let sec_key = "secret";
    let tiny_json_1 = serde_json::json!({tok_key: "tiny", sec_key: SECRET_MARKER, "ok": 1}).to_string();
    let tiny_json_2 = serde_json::json!({tok_key: "tiny", sec_key: SECRET_MARKER, "ok": 2}).to_string();

    let mut long_token_case = String::new();
    long_token_case.push_str(FACT_A);
    for i in 0..20usize {
        let _ = writeln!(long_token_case, "[INFO] warmup line {i}");
    }
    let _ = writeln!(long_token_case, "{pwd_key}={}", "A".repeat(4_500));
    let _ = writeln!(long_token_case, "{tiny_json_1}");
    let _ = writeln!(long_token_case, "[INFO] tail line");
    let (out_tok, omitted_tok) =
        assert_chunk_invariant(&long_token_case, OversizedJsonPolicy::FailClosed)?;
    assert_eq!(omitted_tok, 0);
    assert!(!out_tok.contains(SECRET_MARKER));
    assert!(!out_tok.contains(&"A".repeat(200)));

    // 2) Multi-line quoted identity field separated by > 4 KiB of blank/separator bridge lines
    //    triggers StreamScanner DrainingOversizedToken on short lines only.
    let usr_field = "user";
    let mut bridge_case = String::new();
    bridge_case.push_str(FACT_A);
    let _ = writeln!(bridge_case, "\"{usr_field}\":");
    for _ in 0..4_085usize {
        bridge_case.push('\n');
    }
    bridge_case.push_str("\"oversized_identity_payload_crossing_frame\n");
    let _ = writeln!(bridge_case, "{tiny_json_2}");
    bridge_case.push_str(FACT_B);
    let (out_bridge, omitted_bridge) =
        assert_chunk_invariant(&bridge_case, OversizedJsonPolicy::FailClosed)?;
    assert_eq!(omitted_bridge, 0);
    assert!(out_bridge.contains("E0308"));
    assert!(out_bridge.contains("E0599"));
    assert!(!out_bridge.contains(SECRET_MARKER));

    // 3) Unclosed multiline backtick quote inside Plain batch MUST fail closed on later broken JSON.
    let broken = r#"{"token": NaN}"#;
    let unclosed_quote_case = format!(
        "{FACT_A}const tpl = `\n{}\n{broken}\n`;\n",
        "[INFO] middle line\n".repeat(40)
    );
    for part in [
        Partition::LineByLine,
        Partition::FixedBytes(1),
        Partition::FixedBytes(17),
        Partition::FixedBytes(4096),
        Partition::Whole,
    ] {
        assert!(
            run_with_partition(&unclosed_quote_case, part, OversizedJsonPolicy::FailClosed).is_err(),
            "open quote across plain batch must fail closed"
        );
    }
    Ok(())
}

#[test]
fn stress_ten_thousand_plain_lines_preserves_facts_and_redacts_secret() -> Result<(), Box<dyn Error>> {
    let api_field = "api_key";
    let mut payload = String::with_capacity(700_000);
    payload.push_str(FACT_A);
    for i in 0..10_500usize {
        if i == 5_000 {
            let _ = writeln!(payload, "[INFO] auth {api_field}={SECRET_MARKER} status=ok");
        } else {
            let _ = writeln!(
                payload,
                "2026-12-26T12:00:00Z [INFO] worker=1 req={i:06} status=ok"
            );
        }
    }
    payload.push_str(FACT_B);

    let (whole_out, whole_omitted) =
        run_with_partition(&payload, Partition::Whole, OversizedJsonPolicy::FailClosed)?;
    let (chunked_out, chunked_omitted) =
        run_with_partition(&payload, Partition::FixedBytes(4096), OversizedJsonPolicy::FailClosed)?;
    assert_eq!(whole_omitted, 0);
    assert_eq!(chunked_omitted, 0);
    assert_eq!(whole_out, chunked_out);
    assert!(whole_out.contains("E0308"), "missing first fact");
    assert!(whole_out.contains("E0599"), "missing second fact");
    assert!(whole_out.contains("{{ref:sec_"), "secret was not redacted");
    assert!(!whole_out.contains(SECRET_MARKER), "secret leaked");
    Ok(())
}

#[test]
fn json_frame_anti_dos_linear_on_repeated_unclosed_and_nested_openers() -> Result<(), Box<dyn Error>>
{
    let repeated_bracket = "[x".repeat(2_000);
    let repeated_brace = "{".repeat(2_000);
    let nested_closed = format!("{}{}", "[x".repeat(2_000), "]".repeat(2_000));
    let colon_spam = "[x:y".repeat(2_000);
    let quoted_object_spam = r#"{"a":x"#.repeat(2_000);
    let escaped_quote_spam = r#"[x \" "#.repeat(2_000);
    let leading_quote_spam = format!("\" {}", "[x".repeat(2_000));

    assert!(matches!(json_frame(&repeated_bracket, true)?, JsonFrame::Text));
    assert!(matches!(json_frame(&repeated_bracket, false)?, JsonFrame::Pending(0)));

    assert!(matches!(json_frame(&repeated_brace, true)?, JsonFrame::Text));
    assert!(matches!(json_frame(&repeated_brace, false)?, JsonFrame::Pending(1999)));

    assert!(matches!(json_frame(&nested_closed, true)?, JsonFrame::Text));
    assert!(matches!(json_frame(&nested_closed, false)?, JsonFrame::Text));

    assert!(matches!(json_frame(&colon_spam, true)?, JsonFrame::Text));
    assert!(matches!(json_frame(&colon_spam, false)?, JsonFrame::Pending(0)));

    assert!(matches!(json_frame(&quoted_object_spam, true)?, JsonFrame::Text));
    assert!(matches!(json_frame(&quoted_object_spam, false)?, JsonFrame::Pending(0)));

    assert!(matches!(json_frame(&escaped_quote_spam, true)?, JsonFrame::Text));
    assert!(matches!(json_frame(&leading_quote_spam, true)?, JsonFrame::Text));

    // A private key at the end of thousands of unclosed `[x` MUST still fail closed at EOF.
    let tok_key = "token";
    let buried_private = format!("{repeated_bracket} \"{tok_key}\": \"{SECRET_MARKER}\"");
    assert!(
        matches!(json_frame(&buried_private, true), Err(ProxyError::InvalidHttp(_))),
        "private field after repeated `[x` must fail closed"
    );

    // A complete non-private JSON object after thousands of unclosed `[x` MUST still be framed.
    let buried_valid = format!("{repeated_bracket} {{\"ok\": 1}}");
    let frame = json_frame(&buried_valid, true)?;
    let expected_start = repeated_bracket.len() + 1;
    assert!(
        matches!(frame, JsonFrame::Complete(ref span) if *span == (expected_start..buried_valid.len())),
        "complete JSON after repeated `[x` must remain discoverable"
    );

    // Balanced container with escaped quotes and nested brackets preserves exact framing
    // both on the direct path and after exceeding DIRECT_SCAN_BUDGET (FrameIndex DP path).
    let budget_prefix = format!("[x{}]", " ".repeat(300));
    let escaped_balanced = format!(r#"{budget_prefix} [x\"y"] {{"ok": 1}}"#);
    let frame_esc = json_frame(&escaped_balanced, false)?;
    assert!(matches!(
        frame_esc,
        JsonFrame::Complete(ref span) if escaped_balanced.get(span.clone()) == Some(r#"{"ok": 1}"#)
    ));

    let escaped_private = format!("{budget_prefix} [x\\\"y\" \"{tok_key}\": \"{SECRET_MARKER}\"]");
    assert!(matches!(
        json_frame(&escaped_private, false),
        Err(ProxyError::InvalidHttp(_))
    ));
    Ok(())
}
