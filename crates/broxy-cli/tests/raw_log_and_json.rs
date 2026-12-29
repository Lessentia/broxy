//! End-to-end tests for `broxy log slice --raw`, `broxy log grep --raw`,
//! `broxy run --raw`, and compact single-line JSON passthrough.

#[path = "raw_log_and_json/raw_commands.rs"]
mod raw_commands;
#[path = "raw_log_and_json/retention.rs"]
mod retention;
#[path = "raw_log_and_json/streams.rs"]
mod streams;

use broxy_logzoom::{COMPACT_JSON_PASSTHROUGH_MAX_BYTES, is_compact_json_line};
use broxy_proxy::{IpcServer, SessionDaemon};
use retention::incompressible_noise_lines;
use std::{
    error::Error,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .current_dir(dir);
    cmd
}

fn success(out: Output) -> Result<String> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

fn validate_json_stdin(dir: &Path, payload: &str) -> Result<Output> {
    let mut child = cli(dir)
        .args(["validate", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes())?;
    }
    Ok(child.wait_with_output()?)
}

fn extract_log_ref(digest: &str) -> Option<String> {
    let start = digest.find("{{ref:log_")?;
    let tail = digest.get(start..)?;
    let end = tail.find("}}")? + 2;
    tail.get(..end).map(str::to_owned)
}

#[test]
fn compact_single_line_json_passes_through_and_redacts_secrets() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;

    let secret = concat!("sk_live_", "0123456789abcdefghijklmnop");
    let json = format!(
        r#"{{"verdict":"PASS","token":"{secret}","pad":"{}"}}"#,
        "x".repeat(3_480)
    );
    assert!(json.len() > 3_500 && json.len() < COMPACT_JSON_PASSTHROUGH_MAX_BYTES);

    for socket in ["absent", "live"] {
        let out = success(
            cli(dir)
                .args(["run", "--socket", socket, "--", "printf", "%s\n", &json])
                .output()?,
        )?;
        assert!(
            !out.contains(secret),
            "secret leaked on socket={socket}: {out}"
        );
        assert!(
            out.contains("{{ref:sec_"),
            "expected redacted secret handle on socket={socket}"
        );
        assert!(
            !out.contains("{{ref:log_"),
            "compact 3.5 KiB JSON should not be folded into a log digest"
        );
        let validated = validate_json_stdin(dir, &out)?;
        assert!(
            validated.status.success(),
            "stdout was not valid JSON: {}",
            String::from_utf8_lossy(&validated.stdout)
        );
    }

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn log_slice_raw_recovers_large_json_and_discloses_truncation_on_stderr() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;

    let secret = concat!("sk_live_", "9876543210zyxwvutsrqponmlk");
    let large_json = format!(
        r#"{{"verdict":"PASS","token":"{secret}","items":"{}"}}"#,
        "y".repeat(24 * 1024)
    );

    let digest = success(
        cli(dir)
            .args([
                "run",
                "--socket",
                "live",
                "--",
                "printf",
                "%s\n",
                &large_json,
            ])
            .output()?,
    )?;
    let handle = extract_log_ref(&digest).ok_or("expected compressed log handle")?;

    let numbered = success(
        cli(dir)
            .args(["log", "slice", "--socket", "live", &handle, "1..1"])
            .output()?,
    )?;
    assert!(numbered.starts_with("1: {"));
    assert!(!validate_json_stdin(dir, &numbered)?.status.success());

    let raw_out = cli(dir)
        .args(["log", "slice", "--socket", "live", "--raw", &handle, "1..1"])
        .output()?;
    assert!(raw_out.stderr.is_empty());
    let raw_json = success(raw_out)?;
    assert!(
        !raw_json.contains(secret),
        "secret leaked in log slice --raw"
    );
    assert!(raw_json.contains("{{ref:sec_"));
    assert!(raw_json.starts_with("{\"verdict\":\"PASS\""));
    let validated = validate_json_stdin(dir, &raw_json)?;
    assert!(
        validated.status.success(),
        "raw slice failed json validation: {}",
        String::from_utf8_lossy(&validated.stdout)
    );

    // Compressible 600 KiB capture: full archive is retained in live daemon, while wide
    // `log slice --raw` enforces the 512 KiB response byte limit and discloses completeness on stderr.
    let clipped_digest = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "yes row | head -n 150000"])
            .output()?,
    )?;
    assert!(
        clipped_digest.contains("summary excerpt (full archive retained)")
            && !clipped_digest.contains("capture truncated"),
        "expected full-archive summary note without capture truncated: {clipped_digest}"
    );
    let clipped_handle =
        extract_log_ref(&clipped_digest).ok_or("expected handle for archived log")?;
    let trunc_raw = cli(dir)
        .args([
            "log",
            "slice",
            "--socket",
            "live",
            "--raw",
            &clipped_handle,
            "1..200000",
        ])
        .output()?;
    assert!(trunc_raw.status.success());
    let trunc_stdout = String::from_utf8(trunc_raw.stdout)?;
    let trunc_stderr = String::from_utf8(trunc_raw.stderr)?;
    assert!(!trunc_stdout.contains("[broxy log truncated:"));
    assert!(trunc_stdout.starts_with("row\nrow\n"));
    assert!(trunc_stdout.len() <= 512 * 1024);
    assert!(
        trunc_stderr.contains("[broxy log truncated: response limit "),
        "expected response limit notice: {trunc_stderr}"
    );
    assert!(
        trunc_stderr.contains("archive complete 1..=150000"),
        "expected archive complete notice: {trunc_stderr}"
    );
    let tail_raw = cli(dir)
        .args([
            "log",
            "slice",
            "--socket",
            "live",
            "--raw",
            &clipped_handle,
            "149999..150000",
        ])
        .output()?;
    assert!(tail_raw.status.success());
    assert!(
        tail_raw.stderr.is_empty(),
        "unexpected stderr on complete tail slice: {}",
        String::from_utf8_lossy(&tail_raw.stderr)
    );
    assert_eq!(String::from_utf8(tail_raw.stdout)?, "row\nrow\n");

    // Independent incompressible ~900 KiB overflow: real archive eviction discloses retained lines.
    let mut rng = 0x5555_aaaa_1234_9876u64;
    std::fs::write(
        dir.join("overflow.log"),
        incompressible_noise_lines(&mut rng, 11_500),
    )?;
    let overflow_digest = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "cat", "overflow.log"])
            .output()?,
    )?;
    assert!(
        overflow_digest.contains("capture truncated"),
        "incompressible overflow must disclose capture truncated: {overflow_digest}"
    );
    let overflow_handle =
        extract_log_ref(&overflow_digest).ok_or("expected handle for evicted log")?;
    let evicted_raw = cli(dir)
        .args([
            "log",
            "slice",
            "--socket",
            "live",
            "--raw",
            &overflow_handle,
            "1..200000",
        ])
        .output()?;
    assert!(evicted_raw.status.success());
    let evicted_stdout = String::from_utf8(evicted_raw.stdout)?;
    let evicted_stderr = String::from_utf8(evicted_raw.stderr)?;
    assert!(!evicted_stdout.contains("[broxy log truncated:"));
    assert!(evicted_stdout.len() <= 512 * 1024);
    assert!(
        evicted_stderr.contains("[broxy log truncated: retained lines 1..="),
        "expected retained lines eviction notice: {evicted_stderr}"
    );

    // log grep vs log grep --raw
    let multi = "alpha\nneedle one\nbeta\nneedle two\n".repeat(40);
    let multi_digest = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "printf", "%s", &multi])
            .output()?,
    )?;
    let multi_handle = extract_log_ref(&multi_digest).ok_or("expected multi-line handle")?;
    let grep_num = success(
        cli(dir)
            .args([
                "log",
                "grep",
                "--socket",
                "live",
                "--limit",
                "2",
                &multi_handle,
                "needle",
            ])
            .output()?,
    )?;
    assert_eq!(grep_num, "2: needle one\n4: needle two\n");
    let grep_raw = success(
        cli(dir)
            .args([
                "log",
                "grep",
                "--socket",
                "live",
                "--limit",
                "2",
                "--raw",
                &multi_handle,
                "needle",
            ])
            .output()?,
    )?;
    assert_eq!(grep_raw, "needle one\nneedle two\n");

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn run_raw_preserves_stdout_on_failure_and_keeps_security_guards() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;

    let secret = concat!("sk_live_", "11223344556677889900abcdef");
    let big_fail_json = format!(
        r#"{{"verdict":"FAIL","token":"{secret}","detail":"{}"}}"#,
        "z".repeat(24 * 1024)
    );
    let script = format!("printf '%s\\n' '{big_fail_json}'; exit 1");

    let out = cli(dir)
        .args(["run", "--socket", "live", "--raw", "--shell", "--", &script])
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout)?;
    assert!(!stdout.contains(secret), "secret leaked in run --raw");
    assert!(stdout.contains("{{ref:sec_"));
    assert!(!stdout.starts_with("FAILED"));
    let validated = validate_json_stdin(dir, &stdout)?;
    assert!(validated.status.success());

    // AST guard still blocks destructive commands under --raw.
    let blocked = cli(dir)
        .args(["run", "--socket", "live", "--raw", "--", "rm", "-rf", "/"])
        .output()?;
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8(blocked.stderr)?.contains("BLOCKED"));

    // --raw is rejected on unrelated IPC commands.
    for bad in [&["burn", "--raw"][..], &["stats", "--raw"]] {
        let res = cli(dir).args(bad).output()?;
        assert_eq!(res.status.code(), Some(2), "{bad:?}");
    }

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}
