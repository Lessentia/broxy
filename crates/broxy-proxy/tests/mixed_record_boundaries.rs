//! Paired local recovery corpus. Check the actual redacted transcript, including line endings.
use broxy_proxy::{OMITTED_MALFORMED_JSON_LINE, plan_mixed_isolation, shell::redaction::Surface};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{SessionSalt, Vault, VaultConfig};

type Result = std::result::Result<(), Box<dyn std::error::Error>>;
const CANARY: &str = "fixtureHidden";
const NOTICE: &str = OMITTED_MALFORMED_JSON_LINE;

fn fixtures() -> (String, String, String) {
    let good = serde_json::json!({"token":CANARY}).to_string();
    let broken = good.replace('}', ",\"elapsed\":NaN}");
    let clipped = good.trim_end_matches('}').to_owned();
    (good, broken, clipped)
}

#[test]
fn local_mixed_recovery_corpus() -> Result {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([31; 32]));
    let (good, broken, clipped) = fixtures();
    let private_key = serde_json::json!({format!("{CANARY}@example.org"): 123}).to_string();
    let cases = [
        (
            "baseline",
            format!("build failed\n{broken}\n"),
            "build failed",
            1,
        ),
        (
            "protected key",
            format!("diagnostics\nWARN {private_key}\n"),
            "diagnostics",
            1,
        ),
        (
            "both failures",
            format!("{broken}\nready\n{private_key}\n"),
            "ready",
            2,
        ),
        (
            "log level",
            format!("[INFO] ready\n[WARN] dump {broken}\n"),
            "ready",
            1,
        ),
        (
            "timestamp",
            format!("[21:14:05] starting\n{broken}"),
            "starting",
            1,
        ),
        (
            "progress",
            format!("{broken}\r\n[2/3] compiling\r\n"),
            "compiling",
            1,
        ),
        (
            "bracketed siblings",
            format!("[worker-1] {good}\n[worker-2] {broken}"),
            "worker-1",
            1,
        ),
        (
            "rust",
            format!("fn report() {{\n    let x = '{broken}';\n}}\n"),
            "report()",
            1,
        ),
        (
            "diff",
            format!("+ if (verbose) {{\n+   dump({broken});\n+ }}\n"),
            "verbose",
            1,
        ),
        (
            "match arm",
            format!("Some(row) => {{\nlog {broken}\nrow processed\n"),
            "processed",
            1,
        ),
        (
            "several",
            format!("[INFO] start\n{broken}\n[WARN] retry\n{broken}\n{broken}\n"),
            "retry",
            3,
        ),
        (
            "pretty before",
            format!("ready\n{clipped},\n  \"ok\": true\n}}\n{broken}\n"),
            "ready",
            1,
        ),
        (
            "pretty after",
            format!("ready\n{broken}\n{clipped},\n  \"ok\": true\n}}\n"),
            "ready",
            1,
        ),
        (
            "array sibling",
            format!("ready\n[{good},\n {good}]\n{broken}\n"),
            "ready",
            1,
        ),
        (
            "ndjson",
            format!("reading rows\n{good}\n{clipped}\n{good}\n"),
            "reading rows",
            1,
        ),
        (
            "log clip",
            format!("INFO payload {clipped}\nINFO finished\n"),
            "finished",
            1,
        ),
        (
            "trailing comma",
            format!("stderr: {clipped},\r\nstdout: complete\r\n"),
            "complete",
            1,
        ),
        (
            "multiple clips",
            format!("start\n{clipped}\n{good}\n{clipped}\nfinished\n"),
            "finished",
            2,
        ),
        (
            "ansi",
            format!("\x1b[31m[WARN]\x1b[0m test\n{broken}\n"),
            "test",
            1,
        ),
        (
            "python",
            format!("Traceback (most recent call last):\n  print('{broken}')\nValueError\n"),
            "ValueError",
            1,
        ),
    ];
    let mut refused = Vec::new();
    for (name, input, kept, omissions) in &cases {
        assert!(
            Surface::Provider
                .redact_mixed_transcript(&engine, &policy, &mut vault, input, 1)
                .is_err(),
            "{name}"
        );
        assert!(
            Surface::Local
                .content(&engine, &policy, &mut vault, input, 1)
                .is_err(),
            "{name}"
        );
        let Ok(out) =
            Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, input, 1)
        else {
            refused.push(name);
            continue;
        };
        assert!(!out.text.contains(CANARY), "{name}");
        assert!(out.text.contains(kept), "{name}");
        assert_eq!(out.omitted_lines, *omissions, "{name}");
        assert_eq!(
            out.text.lines().filter(|line| *line == NOTICE).count(),
            *omissions,
            "{name}"
        );
        assert_eq!(out.text.lines().count(), input.lines().count(), "{name}");
        assert_eq!(
            out.text.matches("\r\n").count(),
            input.matches("\r\n").count(),
            "{name}"
        );
        assert_eq!(out.text.ends_with('\n'), input.ends_with('\n'), "{name}");
        if input.contains(&good) || name.starts_with("pretty") {
            assert!(out.text.contains("{{ref:sec_"), "{name}");
        }
    }
    assert!(
        refused.is_empty(),
        "recovered {}/{}; refused {refused:?}",
        cases.len() - refused.len(),
        cases.len()
    );
    Ok(())
}

#[test]
fn ambiguous_or_document_only_inputs_stay_closed() -> Result {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([32; 32]));
    let (good, broken, clipped) = fixtures();
    let dashes = "-".repeat(5);
    let key = "token";
    let cases = [
        format!("{good}\n{clipped}\n{good}\n"),
        format!("[true]\n{broken}\n"),
        format!("[1, 2]\n{broken}\n"),
        format!("{{\n \"a\": 1\n}}\n{broken}\n"),
        format!("{{\n \"a\" : 1\n}}\n{broken}\n"),
        format!("[INFO] {broken}\n"),
        format!("log\n{clipped}\n"),
        format!("log\n{clipped}\n \ninvalid}}\n"),
        format!("log\n{clipped},\n \"{key}\" : \"{CANARY}\"\n}}\n"),
        format!("log\n{clipped}\nfinished\n}}\n"),
        format!("log\n{clipped}\nfinished\n\"{key}\": \"{CANARY}\"\n"),
        format!("log\n{{\"{key}\":\n{CANARY}\nfinished\n"),
        format!("log\n{{\"{key}\":\"{CANARY}\nfinished\n"),
        format!("log\n{{\"{key}\":\"{CANARY}\\\"\nfinished\n"),
        format!("log\n{broken} {clipped}\nfinished\n"),
        format!("log\n[NaN,\n{broken}\n]\n"),
        format!("log\nINFO {{\n{broken}\n}}\n"),
        format!("log\nfn demo() {{\n\"x\": {broken}\n}}\n"),
        format!("log\nconst t = \u{60}\nfn demo() {{\n{broken}\n}}\n{CANARY}\u{60}\n"),
        format!("log\nlet s = r#\"\n{clipped}\nfinished\n\"#;\n"),
        format!("log\nvalue = '''\n{broken}\n{CANARY}\n'''\n"),
        format!("log\n{dashes}BEGIN PRIVATE KEY{dashes}\n{clipped}\nfinished\n"),
        format!("log\n{broken}\n{dashes}END PRIVATE KEY{dashes}\n"),
        format!("log\n{broken}\n\n}}\n"),
    ];
    let mut unsafe_indices = Vec::new();
    for (index, input) in cases.iter().enumerate() {
        let result = Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, input, 1);
        if let Ok(out) = &result {
            assert!(!out.text.contains(CANARY), "case {index}");
        }
        if result.is_ok() || plan_mixed_isolation(input).is_some() {
            unsafe_indices.push(index);
        }
    }
    assert!(
        unsafe_indices.is_empty(),
        "unexpected recovery {unsafe_indices:?}/{}",
        cases.len()
    );
    Ok(())
}

#[test]
fn clean_controls_preserve_text_and_protect_valid_documents() -> Result {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([33; 32]));
    let (good, _, clipped) = fixtures();
    for input in [
        "fn main() {\n    println!(\"ok\");\n}\n",
        "[INFO] ready\n[WARN] done\n",
        "Traceback:\n    rows[index\nSyntaxError\n",
        "diff --git a/demo b/demo\n+ if (value) {\n- }\n",
        "report {\"elapsed\":NaN}\n",
        "expected a literal {\n",
    ] {
        let out = Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, input, 1)?;
        assert_eq!(out.omitted_lines, 0);
        assert_eq!(out.text, input);
    }
    for input in [
        format!("log\n{good}\n"),
        format!("[INFO] {good}\n{good}\n"),
        format!("log\n{clipped}\n \n}}\n"),
    ] {
        let out =
            Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)?;
        assert_eq!(out.omitted_lines, 0);
        assert!(!out.text.contains(CANARY));
        assert!(out.text.contains("{{ref:sec_"));
    }
    Ok(())
}

#[test]
fn leading_omissions_never_expose_member_or_literal_continuations() -> Result {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([34; 32]));
    let key = "token";
    let bad = format!("{{\"{key}\": NaN}}\n");
    let device = format!("{{\"deviceId\": \"dev1\", \"{key}\": NaN}}\n");
    for (record, tail) in [
        (&bad, r#""clientSecret": "xJ8""#),
        (&bad, r#""token": "k9""#),
        (&device, r#""label": "MyMacBook""#),
        (&bad, "}"),
        (&bad, "]"),
        (&bad, ","),
        (&bad, "\"\"\""),
        (&bad, "'''"),
        (&bad, "\"#;"),
    ] {
        for count in [1, 2, 4] {
            for gap in ["", "\r\n \n"] {
                let input = format!("{}{gap}{tail}\nlog\n", record.repeat(count));
                let out =
                    Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1);
                assert!(out.is_err());
                assert!(plan_mixed_isolation(&input).is_none());
            }
        }
    }
    let input = format!("{bad}{bad}log\n");
    let out = Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)?;
    assert!(out.text == format!("{NOTICE}\n{NOTICE}\nlog\n"));
    Ok(())
}

#[test]
fn code_block_cannot_justify_a_second_open_object() -> Result {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([35; 32]));
    let (_, broken, clipped) = fixtures();
    for prefix in ["fn report() {", "Some(row) => {", "+ if (verbose) {"] {
        let input = format!("{prefix}\n{clipped}\nfinished\n");
        assert!(plan_mixed_isolation(&input).is_none());
        assert!(
            Surface::Local
                .redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)
                .is_err()
        );
        let input = format!("{prefix}\n{broken}\nfinished\n");
        let out =
            Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)?;
        assert!(out.text == format!("{prefix}\n{NOTICE}\nfinished\n"));
    }
    Ok(())
}
