//! Run the same test file with --nocapture on 3b8057af and the candidate.
//! Count literal witnesses per response, including fact notices in the byte cost.
use broxy_logzoom::{
    ExitOutcome, FactKey, FactQuery, FieldName, LogStore, RedactedTranscript, ReportMode,
    TranscriptCapture, domain::window::LineMap, facts_from_view_page, triage_transcript,
};
use broxy_vault::{RefHandle, RefKind};
use std::fmt::Write;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const FAILURE: ExitOutcome = ExitOutcome::ExitCode(1);
const LIMIT: usize = 16 * 1024;

fn report(raw: &str, outcome: ExitOutcome, mode: ReportMode) -> Result<(String, LogStore)> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw.into()),
        outcome,
        truncated: false,
    };
    let rendered = tx.report(LineMap::default(), Some((&mut store, handle, 1)), mode);
    if mode == ReportMode::Triage {
        assert_eq!(rendered, store.triage_at("log_cafe", 2)?);
    }
    Ok((rendered, store))
}

fn facts(raw: &str, names: &[&str]) -> Result<String> {
    let (_, mut store) = report(raw, FAILURE, ReportMode::Agent)?;
    let fields = names
        .iter()
        .copied()
        .map(FieldName::try_from)
        .collect::<std::result::Result<_, _>>()?;
    let q = FactQuery::try_new(
        FactKey::try_from("build-17")?,
        fields,
        None,
        None,
        None,
        None,
    )?;
    let page = store.facts_at("log_cafe", &q, 2)?;
    let wire = store.view_at("log_cafe", q.daemon_view()?, 3)?;
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    assert_eq!(page, facts_from_view_page(handle.as_str(), &q, &wire)?);
    let mut result = page.text;
    if let Some(note) = page.truncation_notice {
        result.push_str(&note);
    }
    Ok(result)
}

#[derive(Default)]
struct Score {
    bytes: usize,
    hits: usize,
    total: usize,
}

impl Score {
    fn record(&mut self, name: &str, raw: &str, output: &str, required: &[&str]) {
        assert!(output.len() <= LIMIT);
        let hits = required.iter().filter(|s| output.contains(**s)).count();
        println!(
            "{name} hits={hits}/{} bytes={} raw={}",
            required.len(),
            output.len(),
            raw.len()
        );
        self.bytes += output.len();
        self.hits += hits;
        self.total += required.len();
    }
}

fn filler() -> Result<String> {
    let mut raw = String::new();
    for i in 0..410 {
        writeln!(
            raw,
            "building object {i} in target/debug/build/project/src/module_{i}.o"
        )?;
    }
    Ok(raw)
}

fn pytest_diff() -> Result<String> {
    let mut raw = String::from("E   assert result == expected\nE     Full diff:\n");
    for i in 0..58 {
        writeln!(raw, "E         'unchanged_item_{i}': '{}',", "d".repeat(85))?;
    }
    raw.push_str("E     -   'mode': 'direct',\nE     +   'mode': 'proxy',\nE       }\n\ntests/test_build.py:83: AssertionError\n");
    Ok(raw)
}

#[test]
fn paired_first_response_cost() -> Result {
    let prefix = "field_λ, ".repeat(48);
    let suffix = "field_ω, ".repeat(50);
    let rust = format!(
        "thread 'decode' panicked at src/codec.rs:52:5:\nassertion `left == right` failed\n  left: [{prefix}color_red, {suffix}]\n right: [{prefix}color_blue, {suffix}]\n"
    );
    let jest = format!(
        "FAIL tests/theme.test.ts\n  ● palette\n    expect(received).toEqual(expected)\n\n    Expected: [{prefix}rgb_dark, {suffix}]\n    Received: [{prefix}rgb_light, {suffix}]\n    at tests/theme.test.ts:17:8\n"
    );
    let metrics = format!(
        "ERROR build job=build-17 args={} exit_code=127 passed=37 failed=2 sha=af892ed count=39\n",
        "-Wextra,".repeat(80)
    );
    let build = "error: failed to run custom build command for `parser v1.0.0`\n\nCaused by:\n  process didn't exit successfully: `build-script-build` (exit status: 101)\n  --- stdout\n  cargo:rerun-if-changed=src/parser.c\n";
    let pytest = pytest_diff()?;
    let rustc = format!(
        "error[E0308]: mismatched types\n  --> src/lib.rs:40:3\n{}  = note: expected `u32`\n             found `u8`\n  = help: use u32::from\n",
        "   |\n".repeat(28)
    );
    let shell = "scripts/compile.sh: line 47: cc: command not found\n";
    let mut fail = Score::default();
    for (name, body, required) in [
        (
            "rust",
            rust.as_str(),
            &["src/codec.rs:52:5", "color_red", "color_blue"][..],
        ),
        (
            "jest",
            &jest,
            &["tests/theme.test.ts:17:8", "rgb_dark", "rgb_light"],
        ),
        (
            "cargo",
            build,
            &["parser v1.0.0", "build-script-build", "exit status: 101"],
        ),
        (
            "pytest",
            &pytest,
            &["'direct'", "'proxy'", "tests/test_build.py:83"],
        ),
        (
            "rustc",
            &rustc,
            &["src/lib.rs:40:3", "found `u8`", "help: use u32::from"],
        ),
        (
            "metrics",
            &metrics,
            &[
                "job=build-17",
                "exit_code=127",
                "passed=37",
                "failed=2",
                "sha=af892ed",
                "count=39",
            ],
        ),
    ] {
        let raw = format!(
            "{}{body}collecting artifacts\nremoving temp files\ncleanup complete\n",
            filler()?
        );
        let (agent, _) = report(&raw, FAILURE, ReportMode::Agent)?;
        fail.record(name, &raw, &agent, required);
    }
    let mut lookup = Score::default();
    for (name, raw, required) in [
        (
            "pytest_triage",
            pytest.as_str(),
            &[
                "ASSERTION_FAILED",
                "tests/test_build.py",
                "\"line\":83",
                "\"drill_needed\":false",
            ][..],
        ),
        (
            "rustc_triage",
            &rustc,
            &["E0308", "src/lib.rs", "help: use u32::from", "found `u8`"],
        ),
        (
            "shell_triage",
            shell,
            &["CMD_NOT_FOUND", "scripts/compile.sh", "\"line\":47"],
        ),
    ] {
        let (out, _) = report(raw, FAILURE, ReportMode::Triage)?;
        lookup.record(name, raw, &out, required);
    }
    let cli = "job=build-17\n  exit_code : 127\n  passed    : 37\n  failed    : 2\n  path      : src/build.rs\n";
    let json = r#"{"job":"build-17","test.passed":37,"test.failed":2,"build.sha":"af892ed","artifact":{"count":4}}"#;
    for (name, raw, fields, expected) in [
        (
            "cli_facts",
            cli,
            ["exit_code", "passed", "failed", "path"],
            [
                "exit_code=127",
                "passed=37",
                "failed=2",
                "path=src/build.rs",
            ],
        ),
        (
            "json_facts",
            json,
            ["test.passed", "test.failed", "build.sha", "artifact.count"],
            [
                "test.passed=37",
                "test.failed=2",
                "build.sha=af892ed",
                "artifact.count=4",
            ],
        ),
    ] {
        let out = facts(raw, &fields)?;
        lookup.record(name, raw, &out, &expected);
    }
    let mut clean = Score::default();
    let cargo = "   Compiling parser v1.0.0\n".repeat(800) + "    Finished dev profile\n";
    let normal = filler()? + "compiled 410 objects\n";
    for (name, raw, needle) in [
        ("clean_cargo", cargo.as_str(), "Finished dev profile"),
        (
            "clean_json",
            "{\"exit_code\":0,\"failed\":0,\"passed\":42}\n",
            "\"passed\":42",
        ),
        ("clean_build", normal.as_str(), "compiled 410 objects"),
        (
            "clean_tests",
            "test parser ... ok\ntest result: ok. 1 passed; 0 failed\n",
            "1 passed",
        ),
    ] {
        let (output, _) = report(raw, ExitOutcome::Success, ReportMode::Agent)?;
        clean.record(name, raw, &output, &[needle]);
    }
    for (name, group) in [("failure", &fail), ("lookup", &lookup), ("clean", &clean)] {
        println!(
            "{name} hits={}/{} bytes={}",
            group.hits, group.total, group.bytes
        );
    }
    assert_eq!(fail.hits, fail.total);
    assert_eq!(lookup.hits, lookup.total);
    assert_eq!(clean.hits, clean.total);
    // UTF-8 bytes with identical handles at 3b8057af.
    assert!(clean.bytes <= 524 && fail.bytes <= 7202);
    Ok(())
}

#[test]
fn dotted_keys_do_not_hide_nested_conflicts_or_borrow_sibling_values() -> Result {
    let raw =
        r#"[{"id":"build-17","test.failed":2,"test":{"failed":3}},{"id":"b18","test.failed":7}]"#;
    let out = facts(raw, &["test.failed"])?;
    assert!(
        out.contains("test.failed=2") && out.contains("test.failed=3"),
        "{out}"
    );
    assert!(!out.contains("test.failed=7"));
    assert!(out.contains("ambiguous: conflicting field #1"));
    Ok(())
}

#[test]
fn aligned_fields_preserve_ownership_and_value_boundaries() -> Result {
    let raw = "job : build-17\n  path  : src/build.rs\n  job : b18\n  passed : 999\n";
    let out = facts(raw, &["path", "passed"])?;
    assert!(out.contains("path=src/build.rs (@2)"), "{out}");
    assert!(!out.contains("999") && out.contains("missing fields: #2"));
    let prose = facts("job=build-17 message: the count : 45\n", &["count"])?;
    assert!(!prose.contains("count=45"), "{prose}");
    Ok(())
}

#[test]
fn shell_coordinates_require_a_safe_leading_script() {
    for head in [
        "/private/test.sh",
        "../src/test.sh",
        "sh: src/test.sh",
        "src/test.shx",
    ] {
        let err = format!("{head}: line 33: run: command not found\n");
        let text = triage_transcript(&err, FAILURE, None);
        assert!(!text.contains("\"file\""), "{text}");
    }
}

#[test]
fn a_distant_pytest_footer_must_still_match_the_exception() -> Result {
    let body = "E       'continued'\n".repeat(50);
    for tail in [
        "tests/unrelated.py:33: ValueError",
        "tests/unrelated.py:33: error: independent",
    ] {
        let raw = format!("E   assert x == y\n{body}\n{tail}\n");
        let (json, _) = report(&raw, FAILURE, ReportMode::Triage)?;
        let doc: serde_json::Value = serde_json::from_str(&json)?;
        assert_eq!(doc["drill_needed"], true);
        assert!(doc["frames"][0].get("file").is_none(), "{json}");
    }
    Ok(())
}

#[test]
fn cargo_separator_cannot_bridge_capture_gaps_or_stream_boundaries() -> Result {
    let head = "error: failed to run custom build command for `parser`\n\n";
    let cause = "Caused by:\n  process didn't exit successfully: `other` (exit status: 101)\n";
    let tail = "cleanup done\n".repeat(3);
    let raw = format!("{head}{cause}{tail}{}", "padding row\n".repeat(1900));
    for (capture, map) in [
        (
            TranscriptCapture::Combined(raw.clone()),
            LineMap::new(vec![(3, 12)], raw.lines().count())?,
        ),
        (
            TranscriptCapture::Separated {
                stdout: head.into(),
                stderr: format!("{cause}{tail}{}", "padding row\n".repeat(1900)),
            },
            LineMap::default(),
        ),
    ] {
        let tx = RedactedTranscript {
            capture,
            outcome: FAILURE,
            truncated: true,
        };
        let out = tx.report(map, None, ReportMode::Agent);
        let block = out
            .split("[ERRORS]")
            .nth(1)
            .ok_or("no diagnostic")?
            .split("\n[")
            .next()
            .ok_or("no body")?;
        assert!(
            !block.contains("Caused by:") && !block.contains("other"),
            "{out}"
        );
    }
    Ok(())
}
