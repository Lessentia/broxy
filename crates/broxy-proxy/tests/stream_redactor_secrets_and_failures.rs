//! Real-secret masking, chunk-boundary splitting (7/17/31 B), and fail-closed verification
//! for `StreamRedactor` plain-line batching and O(N) `json_frame` (PR #24 / 10WH-02).

use std::error::Error;
use std::fmt::Write as _;

use broxy_proxy::{
    JsonRecovery, OMITTED_MALFORMED_JSON_LINE, OversizedJsonPolicy, ProxyError,
    STREAM_DOCUMENT_LIMIT, StreamRedactor,
    shell::redaction::{JsonFrame, Surface, json_frame},
};
use broxy_scanner::{ScanPolicy, ScannerEngine, ScannerError};
use broxy_vault::{SessionSalt, Vault, VaultConfig, VaultError};

const FACT_A: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
const FACT_B: &str = "src/main.rs:99:5: error[E0599]: missing method `seal`\n";

/// Synthetic real-format credentials assembled at runtime (never raw literals in source).
struct SyntheticSecrets {
    aws_key: String,
    gh_tok: String,
    jwt: String,
    bearer_jwt: String,
    pem_begin: String,
    pem_body_a: String,
    pem_body_b: String,
    pem_end: String,
    json_pwd: String,
    json_client_secret: String,
    json_nested_tok: String,
    json_email: String,
}

impl SyntheticSecrets {
    fn build() -> Self {
        let aws_key = ["AK", "IA", "9X7K2M4P", "8Q3R6T5W"].concat();
        let gh_tok = ["gh", "p_", "AbCdEfGhIj", "KlMnOpQrSt", "UvWxYz0123", "456789"].concat();
        let jwt_hdr = ["ey", "J", "hbGciOiJ", "IUzI1NiJ9"].concat();
        let jwt_pay = ["ey", "J", "zdWIiOiJ", "1c2VyLTQyIn0"].concat();
        let jwt_sig = ["SflKxwRJSM", "eKKF2QT4fw", "pMeJf36POk", "6yJV_adQss", "w5c"].concat();
        let jwt = format!("{jwt_hdr}.{jwt_pay}.{jwt_sig}");
        let bearer_jwt = format!("{} {jwt}", ["Bea", "rer"].concat());
        let dashes = "-".repeat(5);
        let pem_begin = format!("{dashes}BEGIN PRIVATE KEY{dashes}");
        let pem_end = format!("{dashes}END PRIVATE KEY{dashes}");
        Self {
            aws_key,
            gh_tok,
            jwt,
            bearer_jwt,
            pem_begin,
            pem_body_a: ["SYNTH_PEM_", "LINE_ALPHA", "_001"].concat(),
            pem_body_b: ["SYNTH_PEM_", "LINE_BRAVO", "_002"].concat(),
            pem_end,
            json_pwd: ["S3cr3t", "_Pass_", "9042!"].concat(),
            json_client_secret: ["cs_live_", "Orbit99", "Delta77"].concat(),
            json_nested_tok: ["ntok_", "Kestrel42", "Fox91"].concat(),
            json_email: ["alice.ops", "@", "corp.example"].concat(),
        }
    }

    fn assert_zero_leaks(&self, output: &str, label: &str) {
        let forbidden = [
            self.aws_key.as_str(),
            "9X7K2M4P",
            self.gh_tok.as_str(),
            "KlMnOpQrSt",
            self.jwt.as_str(),
            "zdWIiOiJ1c2VyLTQyIn0",
            "SflKxwRJSM",
            self.pem_body_a.as_str(),
            self.pem_body_b.as_str(),
            self.json_pwd.as_str(),
            self.json_client_secret.as_str(),
            self.json_nested_tok.as_str(),
            self.json_email.as_str(),
            "482910",
        ];
        for needle in forbidden {
            assert!(
                !output.contains(needle),
                "secret leak `{needle}` in case={label}"
            );
        }
    }
}

#[derive(Clone, Copy)]
enum Partition {
    LineByLine,
    FixedBytes(usize),
    Whole,
}

struct RunResult {
    output: String,
    omitted_lines: usize,
    json_docs_redacted: usize,
    json_docs_changed: usize,
}

fn run_stream(
    input: &str,
    partition: Partition,
    oversized: OversizedJsonPolicy,
    recovery: JsonRecovery,
) -> Result<RunResult, ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut ctx = (
        Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([47; 32])),
        0usize,
        0usize,
    );
    let mut redactor = StreamRedactor::new(oversized, recovery);
    let mut output = String::new();

    match partition {
        Partition::Whole => {
            output.push_str(&push_one(&mut redactor, Some(input), &engine, &policy, &mut ctx)?);
        }
        Partition::LineByLine => {
            for line in input.split_inclusive('\n') {
                output.push_str(&push_one(&mut redactor, Some(line), &engine, &policy, &mut ctx)?);
            }
        }
        Partition::FixedBytes(step) => {
            let mut pos = 0usize;
            while pos < input.len() {
                let mut end = (pos + step).min(input.len());
                while end < input.len() && !input.is_char_boundary(end) {
                    end += 1;
                }
                let slice = input.get(pos..end).unwrap_or("");
                output.push_str(&push_one(&mut redactor, Some(slice), &engine, &policy, &mut ctx)?);
                pos = end;
            }
        }
    }
    output.push_str(&push_one(&mut redactor, None, &engine, &policy, &mut ctx)?);
    Ok(RunResult {
        output,
        omitted_lines: redactor.omitted_lines(),
        json_docs_redacted: ctx.1,
        json_docs_changed: ctx.2,
    })
}

fn push_one(
    redactor: &mut StreamRedactor,
    chunk: Option<&str>,
    engine: &ScannerEngine,
    policy: &ScanPolicy,
    ctx: &mut (Vault, usize, usize),
) -> Result<String, ProxyError> {
    redactor.push(
        chunk,
        engine,
        policy,
        ctx,
        &mut |(vault, _, _), kind, bytes| vault.put(kind, bytes, 1),
        &mut |(vault, docs, changed), json| {
            *docs += 1;
            let masked = Surface::Local.content(engine, policy, vault, json, 1)?;
            if masked != json {
                *changed += 1;
            }
            Ok(masked)
        },
    )
}

fn build_mixed_real_secret_stream(s: &SyntheticSecrets) -> String {
    let k_tok = "token";
    let k_pwd = "password";
    let k_api = "api_key";
    let k_cs = "clientSecret";
    let k_mail = "user_email";

    let valid_inline = serde_json::json!({
        "service": "billing",
        "status": 200,
        k_pwd: s.json_pwd,
        k_cs: s.json_client_secret,
        k_mail: s.json_email,
        "creds": { k_tok: s.json_nested_tok, "pin": 482910 },
        "note": format!("auth {} aws={}", s.bearer_jwt, s.aws_key),
    })
    .to_string();

    let bad_json = serde_json::json!({
        k_tok: serde_json::Value::Null,
        k_api: s.gh_tok,
        "aws": s.aws_key,
        "auth": s.bearer_jwt,
    })
    .to_string()
    .replace("null", "NaN");

    let dup_key_json = format!(
        "{{\"{k_tok}\":\"{}\",\"to\\u006ben\":\"{}\"}}",
        s.json_nested_tok, s.gh_tok
    );

    let mut payload = String::with_capacity(128 * 1024);
    payload.push_str(FACT_A);

    // Adjacent Plain lines inside ONE batch carrying AWS AKIA, GitHub ghp_, Bearer JWT, and ANSI.
    for i in 0..40usize {
        let _ = writeln!(payload, "\x1b[32m[INFO]\x1b[0m pre-batch row={i} stage={{init}}");
    }
    let _ = writeln!(payload, "[INFO] aws_cred={}", s.aws_key);
    let _ = writeln!(payload, "[INFO] gh_cred={}", s.gh_tok);
    let _ = writeln!(payload, "[INFO] Authorization: {}", s.bearer_jwt);
    let _ = writeln!(payload, "\x1b[33m[INFO]\x1b[0m inline_aws {} end", s.aws_key);
    for i in 0..30usize {
        let _ = writeln!(payload, "[INFO] mid-batch row={i} status=ok");
    }

    // Valid inline JSON with private fields + nested credentials + embedded AWS/JWT.
    let _ = writeln!(payload, "[INFO] rpc {valid_inline} ok");

    // Self-contained malformed private JSON with AWS, GitHub, and Bearer JWT (isolated).
    let _ = writeln!(payload, "[WARN] dump {bad_json}");

    // Plain secrets immediately following an isolated bad_json line.
    let _ = writeln!(payload, "[INFO] post-omit {} and {}", s.gh_tok, s.bearer_jwt);

    // Duplicate-key private JSON line (isolated).
    let _ = writeln!(payload, "[WARN] dup {dup_key_json}");

    // Multi-line PEM private key block inside stream, followed by valid JSON.
    let _ = writeln!(payload, "[INFO] key_material_start");
    let _ = writeln!(payload, "{}", s.pem_begin);
    let _ = writeln!(payload, "{}", s.pem_body_a);
    let _ = writeln!(payload, "{}", s.pem_body_b);
    let _ = writeln!(payload, "{}", s.pem_end);
    let _ = writeln!(payload, "[INFO] post-pem {valid_inline}");

    // Multi-line Pending JSON split across line boundaries with real secrets.
    let _ = writeln!(payload, "[INFO] pending {{\"{k_api}\": \"{}\",", s.gh_tok);
    let _ = writeln!(payload, "  \"auth\": \"{}\", \"ok\": true}} done", s.bearer_jwt);

    // Oversized plain line (> 64 KiB) embedding AWS AKIA and GitHub ghp_.
    payload.push_str("[INFO] ");
    payload.push_str(&"pad_item ".repeat(3_600));
    let _ = write!(payload, " {} {} ", s.aws_key, s.gh_tok);
    payload.push_str(&"pad_tail ".repeat(4_000));
    payload.push('\n');

    payload.push_str(FACT_B);
    payload
}

#[test]
fn real_secrets_masked_and_chunk_invariant_across_7_17_31_bytes_and_main_reference()
-> Result<(), Box<dyn Error>> {
    let secrets = SyntheticSecrets::build();
    let payload = build_mixed_real_secret_stream(&secrets);

    // LineByLine mirrors `main`'s per-line StreamRedactor execution one physical line at a time.
    let reference = run_stream(
        &payload,
        Partition::LineByLine,
        OversizedJsonPolicy::FailClosed,
        JsonRecovery::IsolateMixedLines,
    )?;
    assert_eq!(reference.omitted_lines, 2, "expected 2 isolated bad_json lines");
    assert!(reference.json_docs_redacted >= 3, "real redact_doc must run on valid JSON");
    assert!(reference.json_docs_changed >= 3, "redact_doc must transform private JSON");
    secrets.assert_zero_leaks(&reference.output, "LineByLine");
    assert!(reference.output.contains("{{ref:sec_"), "missing sec handle");
    assert!(reference.output.contains("{{ref:jwt_"), "missing jwt handle");
    assert!(reference.output.contains("{{ref:pem_"), "missing pem handle");
    assert!(reference.output.contains(OMITTED_MALFORMED_JSON_LINE));
    assert!(reference.output.contains("E0308") && reference.output.contains("E0599"));
    assert!(reference.output.contains("\"service\":\"billing\"") || reference.output.contains("\"service\": \"billing\""));
    assert!(reference.output.contains("200"));

    for (label, part) in [
        ("7B", Partition::FixedBytes(7)),
        ("17B", Partition::FixedBytes(17)),
        ("31B", Partition::FixedBytes(31)),
        ("4KiB", Partition::FixedBytes(4096)),
        ("whole", Partition::Whole),
    ] {
        let got = run_stream(
            &payload,
            part,
            OversizedJsonPolicy::FailClosed,
            JsonRecovery::IsolateMixedLines,
        )?;
        assert_eq!(got.omitted_lines, reference.omitted_lines, "omitted mismatch {label}");
        assert_eq!(got.output, reference.output, "wire output mismatch vs LineByLine for {label}");
        assert_eq!(got.json_docs_redacted, reference.json_docs_redacted, "redact count {label}");
        assert_eq!(got.json_docs_changed, reference.json_docs_changed, "changed count {label}");
        secrets.assert_zero_leaks(&got.output, label);
    }

    // Strict recovery mode MUST fail closed on the same mixed stream containing bad_json.
    for part in [Partition::FixedBytes(7), Partition::FixedBytes(17), Partition::Whole] {
        let strict = run_stream(
            &payload,
            part,
            OversizedJsonPolicy::FailClosed,
            JsonRecovery::Strict,
        );
        assert!(matches!(strict, Err(ProxyError::InvalidHttp(_))));
    }
    Ok(())
}

#[test]
fn all_fail_closed_branches_reject_malformed_unbalanced_eof_and_oversized_private_json()
-> Result<(), Box<dyn Error>> {
    let s = SyntheticSecrets::build();
    let k_tok = "token";
    let k_api = "api_key";
    let k_pwd = "password";

    let fail_closed_cases = [
        (
            "multiline_malformed_private",
            format!("{FACT_A}{{\n  \"ok\": 1,\n  \"{k_tok}\": NaN,\n  \"{k_api}\": \"{}\"\n}}\n", s.gh_tok),
        ),
        (
            "unfinished_object_at_eof_no_nl",
            format!("{FACT_A}[INFO] batch_a {}\n[INFO] batch_b\n{{\"{k_tok}\": \"{}\"", s.aws_key, s.gh_tok),
        ),
        (
            "unfinished_array_at_eof_no_nl",
            format!("{FACT_A}[INFO] ok\n[{{\"{k_api}\": \"{}\"", s.aws_key),
        ),
        (
            "open_backtick_before_bad_json",
            format!("{FACT_A}const t = `\n[INFO] {}\n{{\"{k_tok}\": NaN, \"{k_pwd}\": \"{}\"}}\n`;\n", s.aws_key, s.json_pwd),
        ),
        (
            "pem_spanning_bad_json",
            format!("{FACT_A}{}\n{{\"{k_tok}\": NaN}}\n{}\n", s.pem_begin, s.pem_end),
        ),
        (
            "post_omission_closing_brace",
            format!("{FACT_A}[WARN] {{\"{k_tok}\": NaN, \"{k_api}\": \"{}\"}}\n}}\n", s.gh_tok),
        ),
        (
            "post_omission_oversized_no_nl",
            format!("{FACT_A}[WARN] {{\"{k_tok}\": NaN}}\n{}", "x".repeat(70 * 1024)),
        ),
        (
            "pure_jsonl_only_malformed_eof",
            format!("{{\"ok\":1}}\n{{\"{k_tok}\": NaN, \"{k_pwd}\": \"{}\"}}\n", s.json_pwd),
        ),
        (
            "adversarial_unclosed_brackets_private_eof",
            format!("{FACT_A}[x{} \"{}\": \"{}\"", "[x".repeat(600), k_tok, s.aws_key),
        ),
        (
            "frame_index_escaped_quote_cyrillic_private",
            format!(
                "{FACT_A}[x{}] [x\\\"привет\" \"{k_pwd}\": \"{}\"]\n",
                " ".repeat(300),
                s.json_pwd
            ),
        ),
    ];

    for (label, input) in fail_closed_cases {
        for part in [
            Partition::LineByLine,
            Partition::FixedBytes(7),
            Partition::FixedBytes(17),
            Partition::FixedBytes(31),
            Partition::Whole,
        ] {
            let res = run_stream(
                &input,
                part,
                OversizedJsonPolicy::FailClosed,
                JsonRecovery::IsolateMixedLines,
            );
            assert!(res.is_err(), "expected fail-closed for {label}");
        }
    }

    // Direct `json_frame` refusal check on post-budget `FrameIndex` with Cyrillic + private key.
    let framed = format!("[x{}] [x\\\"привет\" \"{k_pwd}\": \"{}\"]", " ".repeat(300), s.json_pwd);
    assert!(matches!(json_frame(&framed, true), Err(ProxyError::InvalidHttp(_))));
    assert!(matches!(json_frame(&framed, false), Err(ProxyError::InvalidHttp(_))));
    let safe_framed = format!("[x{}] [x\\\"привет\"] {{\"ok\": 1}}", " ".repeat(300));
    assert!(matches!(json_frame(&safe_framed, false)?, JsonFrame::Complete(_)));

    // Oversized pending JSON (> STREAM_DOCUMENT_LIMIT): FailClosed errors BodyTooLarge;
    // ScanAsText falls back to StreamScanner and still masks every secret with 0 leaks.
    let huge_json = format!(
        "{FACT_A}{{\"{k_api}\":\"{}\",\"auth\":\"{}\",\"pad\":\"{}\",\"tail\":\"{}\"}}\n",
        s.aws_key,
        s.bearer_jwt,
        "p".repeat(STREAM_DOCUMENT_LIMIT + 4096),
        s.gh_tok,
    );
    let fail_big = run_stream(
        &huge_json,
        Partition::FixedBytes(32 * 1024),
        OversizedJsonPolicy::FailClosed,
        JsonRecovery::IsolateMixedLines,
    );
    assert!(matches!(
        fail_big,
        Err(ProxyError::BodyTooLarge { limit }) if limit == STREAM_DOCUMENT_LIMIT
    ));
    let scan_big = run_stream(
        &huge_json,
        Partition::FixedBytes(32 * 1024),
        OversizedJsonPolicy::ScanAsText,
        JsonRecovery::IsolateMixedLines,
    )?;
    assert_eq!(scan_big.omitted_lines, 0);
    s.assert_zero_leaks(&scan_big.output, "ScanAsText_oversized");
    assert!(scan_big.output.contains("{{ref:sec_") && scan_big.output.contains("{{ref:jwt_"));
    Ok(())
}

#[test]
fn vault_error_inside_plain_batch_aborts_before_following_json_redaction() -> Result<(), Box<dyn Error>>
{
    let s = SyntheticSecrets::build();
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let k_tok = "token";
    let payload = format!(
        "{FACT_A}[INFO] secret_line {}\n{}\n[INFO] {{\"status\":200,\"{k_tok}\":\"{}\"}}\n",
        s.aws_key,
        "[INFO] padding line to cross 256B stream frame\n".repeat(12),
        s.gh_tok,
    );

    let mut redactor = StreamRedactor::new(
        OversizedJsonPolicy::FailClosed,
        JsonRecovery::IsolateMixedLines,
    );
    let mut redact_calls = 0usize;
    let res = redactor.push(
        Some(&payload),
        &engine,
        &policy,
        &mut redact_calls,
        &mut |_, _, _| Err(VaultError::Sealed),
        &mut |calls, _| {
            *calls += 1;
            Err(ProxyError::InvalidHttp("redact_doc must not be called".into()))
        },
    );
    assert!(matches!(
        res,
        Err(ProxyError::Scanner(ScannerError::Vault(VaultError::Sealed)))
    ));
    assert_eq!(
        redact_calls, 0,
        "following JSON must never be redacted after plain-batch store failure"
    );
    Ok(())
}
