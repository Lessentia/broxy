//! Track 6A regression tests for Items 5, 6, and 7 in `broxy-cli`:
//! - Item 5: CLI and proxy config merge does not weaken strict baseline and does not
//!   overwrite a configured upstream by lower layers.
//! - Item 6: `verify-file` fails fast on FIFO and symlink-to-FIFO with static stderr.
//! - Item 7: CLI/config/proxy errors are static without echoing inputs, lengths, or offsets.

#[path = "track6a_hardening/diagnostics.rs"]
mod diagnostics;
#[path = "track6a_hardening/policy.rs"]
mod policy;

#[path = "../src/domain"]
pub mod domain {
    pub mod args;
    pub mod config;
    pub mod counter_map;
    pub mod efficiency;
    pub mod feedback;
    pub mod handoff;
    pub mod impact;
    pub mod invocation;
    pub mod project;
    pub mod reconcile;
}

use domain::args::parse as parse_cli_args;
use domain::config::{BroxyConfig, Profile, Toggle};
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn Error>>;

fn broxy_cmd(tmp: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(tmp)
        .env("BROXY_SESSION_MODE", "manual")
        .env("XDG_CONFIG_HOME", tmp)
        .env("HOME", tmp)
        .env_remove("BROXY_POLICY_PATH");
    cmd
}

#[test]
fn cli_and_config_parse_errors_are_static_without_input_echo_or_offsets() {
    // 1. Config parse errors: no raw TOML, no line/column, no secret echo.
    let err_toml = BroxyConfig::parse_toml("upstream = \"CANARY_TOML_SECRET\n")
        .expect_err("bad toml")
        .to_string();
    assert!(
        !err_toml.contains("CANARY_TOML_SECRET")
            && !err_toml.contains("line")
            && !err_toml.contains("column"),
        "{err_toml}"
    );

    for (snippet, canary) in [
        ("[proxy]\nlisten = \"CANARY_LISTEN\"\n", "CANARY_LISTEN"),
        ("[proxy]\nsession_scope = \"CANARY SCOPE!\"\n", "CANARY"),
        (
            "[compliance.ru_152fz]\nauthorized_sinks = [\"CANARY SINK!\"]\n",
            "CANARY",
        ),
        (
            "[compliance.ru_152fz]\nsovereign_allow_hosts = [\"CANARY HOST\"]\n",
            "CANARY",
        ),
    ] {
        let err = BroxyConfig::parse_toml(snippet)
            .expect_err("invalid config")
            .to_string();
        assert!(!err.contains(canary), "leaked `{canary}` in `{err}`");
    }

    // 2. CLI argument parsing errors: no echoing forbidden options or user values.
    let parse_vec = |items: &[&str]| {
        let args: Vec<OsString> = items.iter().map(OsString::from).collect();
        parse_cli_args(args.into_iter())
    };
    let err_forbid = parse_vec(&["proxy", "--no-mitm"]).expect_err("forbidden");
    assert!(
        err_forbid.contains("armored lock") && !err_forbid.contains("--no-mitm"),
        "{err_forbid}"
    );
    let err_prof = parse_vec(&["proxy", "--profile", "CANARY_PROF"]).expect_err("bad profile");
    assert!(!err_prof.contains("CANARY_PROF"), "{err_prof}");
    let err_scope =
        parse_vec(&["proxy", "--session-scope", "CANARY SCOPE!"]).expect_err("bad scope");
    assert!(!err_scope.contains("CANARY"), "{err_scope}");
    let err_mode = parse_vec(&[
        "contour",
        "serve",
        "--upstream",
        "http://127.0.0.1:8000",
        "--mode",
        "CANARY_MODE",
    ])
    .expect_err("bad mode");
    assert!(!err_mode.contains("CANARY_MODE"), "{err_mode}");
}

#[test]
fn item6_verify_file_fifo_and_symlink_fail_fast_with_static_stderr() -> TestResult {
    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const WRONG_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    let tmp = tempfile::tempdir()?;
    let regular = tmp.path().join("regular_payload.bin");
    fs::write(&regular, b"")?;
    let regular_link = tmp.path().join("regular_link.bin");
    symlink(&regular, &regular_link)?;

    // Regular file and symlink-to-regular preserve MATCH (rc=0) and MISMATCH (rc=1) contracts.
    for target in [&regular, &regular_link] {
        let ok = broxy_cmd(tmp.path())
            .args(["verify-file"])
            .arg(target)
            .arg(EMPTY_SHA256)
            .output()?;
        assert_eq!(ok.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&ok.stdout).starts_with("MATCH"));
        assert!(ok.stderr.is_empty());

        let mismatch = broxy_cmd(tmp.path())
            .args(["verify-file"])
            .arg(target)
            .arg(WRONG_SHA256)
            .output()?;
        assert_eq!(mismatch.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&mismatch.stdout).starts_with("MISMATCH"));
        assert!(mismatch.stderr.is_empty());
    }

    // Direct FIFO and symlink-to-FIFO fail fast (<2s) with rc=2, empty stdout, and static stderr.
    let fifo = tmp.path().join("canary_fifo_secret_99");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo).status()?;
    assert!(mkfifo_status.success(), "mkfifo failed");
    let fifo_link = tmp.path().join("canary_link_secret_88");
    symlink(&fifo, &fifo_link)?;

    for target in [&fifo, &fifo_link] {
        let start = Instant::now();
        let mut child = broxy_cmd(tmp.path())
            .args(["verify-file"])
            .arg(target)
            .arg(EMPTY_SHA256)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let deadline = start + Duration::from_secs(2);
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("verify-file hung on FIFO target {}", target.display()).into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        if let Some(mut out) = child.stdout.take() {
            out.read_to_end(&mut stdout)?;
        }
        if let Some(mut err) = child.stderr.take() {
            err.read_to_end(&mut stderr)?;
        }
        assert_eq!(status.code(), Some(2), "expected rc=2 for FIFO target");
        assert!(
            stdout.is_empty(),
            "stdout must be empty on FIFO refusal: {:?}",
            String::from_utf8_lossy(&stdout)
        );
        let err_text = String::from_utf8(stderr)?;
        assert_eq!(
            err_text.trim(),
            "broxy: unsupported directory entry: FIFO",
            "stderr must be static without path, name, or numbers: {err_text:?}"
        );
    }
    Ok(())
}
