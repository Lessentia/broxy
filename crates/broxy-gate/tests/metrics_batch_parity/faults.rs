use super::{
    GATE_BIN, TempDir, TestResult, commit_all, git_text, init_repo, populate_bulk_rs_files,
    real_git_path, write_git_wrapper, write_rel,
};
use std::{
    fs,
    os::unix::process::CommandExt,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

#[test]
fn ratchet_baseline_fails_closed_on_missing_commit_sha() -> TestResult {
    let tmp = TempDir::new("missing-sha")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    init_repo(&repo)?;
    write_rel(&repo, "crates/a/src/domain/lib.rs", b"pub fn ok() {}\n")?;
    let _ = commit_all(&repo, "init")?;

    for bad_rev in [
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        "000000000000",
        "no-such-branch",
    ] {
        let out = Command::new(GATE_BIN)
            .args(["ratchet", "--baseline", bad_rev, "--json"])
            .current_dir(&repo)
            .output()?;
        assert!(!out.status.success(), "{bad_rev} unexpectedly succeeded");
        assert!(out.stdout.is_empty(), "{bad_rev} emitted stdout");
        assert!(!out.stderr.is_empty(), "{bad_rev} had empty stderr");
    }
    Ok(())
}

#[test]
fn ratchet_baseline_fails_closed_on_non_utf8_blob() -> TestResult {
    let tmp = TempDir::new("non-utf8")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    init_repo(&repo)?;
    write_rel(
        &repo,
        "crates/a/src/domain/bad.rs",
        &[0xff, 0xfe, 0x00, 0x80],
    )?;
    let bad_sha = commit_all(&repo, "invalid utf8 blob")?;
    write_rel(&repo, "crates/a/src/domain/bad.rs", b"pub fn fixed() {}\n")?;
    let _ = commit_all(&repo, "fixed")?;

    let out = Command::new(GATE_BIN)
        .args(["ratchet", "--baseline", &bad_sha, "--json"])
        .current_dir(&repo)
        .output()?;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
    Ok(())
}

#[test]
fn ratchet_baseline_fails_closed_on_non_blob_entry_without_deadlock() -> TestResult {
    for name in ["000_gitlink.rs", "line\nbreak.rs", "cr\rfile.rs"] {
        assert_gitlink_rejected(&format!("crates/a/src/shell/{name}"))?;
    }
    Ok(())
}

fn assert_gitlink_rejected(path: &str) -> TestResult {
    let tmp = TempDir::new("non-blob")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    init_repo(&repo)?;
    write_rel(&repo, "crates/a/src/domain/lib.rs", b"pub fn ok() {}\n")?;
    let seed_commit = commit_all(&repo, "seed")?;

    populate_bulk_rs_files(&repo, 150)?;
    let _ = git_text(&repo, &["add", "-A"])?;
    let _ = git_text(
        &repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{seed_commit},{path}"),
        ],
    )?;
    let _ = git_text(
        &repo,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=broxy-test",
            "commit",
            "-qm",
            "commit containing gitlink",
        ],
    )?;
    let bad_sha = git_text(&repo, &["rev-parse", "HEAD"])?.trim().to_owned();

    let _ = git_text(&repo, &["rm", "--cached", path])?;
    let _ = commit_all(&repo, "clean head")?;

    let out = Command::new(GATE_BIN)
        .args(["ratchet", "--baseline", &bad_sha, "--json"])
        .current_dir(&repo)
        .output()?;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("expected blob") && stderr.contains("commit"),
        "unexpected stderr for {path:?}: {stderr}"
    );
    Ok(())
}

fn signal_group(group: &str, signal: &str) -> std::io::Result<bool> {
    let result = Command::new("kill")
        .arg(signal)
        .arg("--")
        .arg(group)
        .output()?;
    Ok(result.status.success())
}

fn fault_output(cmd: &mut Command, fault: &str) -> Result<Output, Box<dyn std::error::Error>> {
    // These faults emit one short diagnostic. Give the gate and its Git shim
    // their own process group so a timeout also stops the sleeping shim.
    let mut gate = cmd
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let group = format!("-{}", gate.id());
    let start = Instant::now();
    while gate.try_wait()?.is_none() {
        if start.elapsed() >= Duration::from_secs(3) {
            let _ = signal_group(&group, "-KILL");
            let _ = gate.kill();
            gate.wait()?;
            return Err(format!("ratchet timed out on {fault}").into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if fault == "broken_pipe" && signal_group(&group, "-0")? {
        let _ = signal_group(&group, "-KILL");
        return Err("Git survived a failed batch write".into());
    }
    Ok(gate.wait_with_output()?)
}

#[test]
fn ratchet_baseline_fails_closed_on_batch_protocol_faults() -> TestResult {
    let real_git = real_git_path()?;
    let tmp = TempDir::new("faults")?;
    let repo = tmp.path().join("repo");
    let shim_dir = tmp.path().join("shim");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&shim_dir)?;
    init_repo(&repo)?;
    // The broken-pipe shim returns this first object's complete, empty body.
    write_rel(&repo, "crates/a/src/domain/lib.rs", b"")?;
    write_rel(&repo, "crates/a/src/shell/second.rs", b"fn other() {}\n")?;
    let base_sha = commit_all(&repo, "init")?;

    let _ = write_git_wrapper(
        &shim_dir,
        r#"#!/bin/sh
if [ "$1" = ls-tree ]; then
    case "$BROXY_TEST_FAULT" in
        short_tree_oid) printf '100644 blob abcd\tcrates/a/src/lib.rs\0'; exit 0 ;;
        non_hex_oid) printf '100644 blob %039dz\tcrates/a/src/lib.rs\0' 0; exit 0 ;;
        unterminated_tree) printf '100644 blob %s\tcrates/a/src/lib.rs' "$BROXY_TEST_COMMIT"; exit 0 ;;
    esac
fi
if [ "$1" != cat-file ] || [ "$2" != --batch ]; then
    exec "$BROXY_TEST_REAL_GIT" "$@"
fi
case "$BROXY_TEST_FAULT" in
    extra_bytes|nonzero_exit)
        "$BROXY_TEST_REAL_GIT" "$@" || exit 1
        if [ "$BROXY_TEST_FAULT" = extra_bytes ]; then
            printf '!'
            exit 0
        fi
        printf 'simulated cat-file failure\n' >&2
        exit 1 ;;
esac
IFS= read -r first || exit 1
case "$BROXY_TEST_FAULT" in
    broken_pipe)
        # Close the read end before replying so the next request cannot race us.
        exec 0<&-
        printf '%s blob 0\n\n' "$first"
        exec sleep 8 ;;
    missing) printf '%s missing\n' "$first" ;;
    wrong_oid) printf '%s blob 4\nabcd\n' "$BROXY_TEST_COMMIT" ;;
    reversed)
        second=$("$BROXY_TEST_REAL_GIT" rev-parse "$BROXY_TEST_COMMIT:crates/a/src/shell/second.rs") || exit 1
        exec "$BROXY_TEST_REAL_GIT" "$@" <<EOF
$second
$first
EOF
        ;;
    wrong_type) printf '%s commit 4\nabcd\n' "$first" ;;
    bad_size) printf '%s blob +4\nabcd\n' "$first" ;;
    out_of_range) printf '%s blob %s0\n' "$first" "$BROXY_TEST_MAX_SIZE" ;;
    overflow) printf '%s blob %s\n' "$first" "$BROXY_TEST_MAX_SIZE" ;;
    unterminated) printf '%s blob 4' "$first" ;;
    truncated) printf '%s blob 4\nab' "$first" ;;
    bad_trailer) printf '%s blob 4\nabcdX' "$first" ;;
    *) exit 1 ;;
esac
"#,
    )?;
    let path_env = format!("{}:{}", shim_dir.display(), std::env::var("PATH")?);

    for (fault, expected_msg) in [
        ("short_tree_oid", "invalid object id"),
        ("non_hex_oid", "invalid object id"),
        ("unterminated_tree", "unterminated git ls-tree"),
        ("broken_pipe", "BrokenPipe"),
        ("missing", "missing git object"),
        ("wrong_oid", "object id mismatch"),
        ("reversed", "object id mismatch"),
        ("wrong_type", "expected blob"),
        ("bad_size", "invalid blob size"),
        ("out_of_range", "invalid blob size"),
        ("overflow", "cannot reserve"),
        ("unterminated", "unterminated git cat-file"),
        ("truncated", "truncated blob"),
        ("bad_trailer", "trailing newline"),
        ("extra_bytes", "unexpected trailing bytes"),
        ("nonzero_exit", "git cat-file --batch failed"),
    ] {
        let mut cmd = Command::new(GATE_BIN);
        cmd.args(["ratchet", "--baseline", &base_sha, "--json"])
            .current_dir(&repo)
            .env("PATH", &path_env)
            .env("BROXY_TEST_REAL_GIT", &real_git)
            .env("BROXY_TEST_COMMIT", &base_sha)
            .env("BROXY_TEST_MAX_SIZE", usize::MAX.to_string())
            .env("BROXY_TEST_FAULT", fault);
        let out = fault_output(&mut cmd, fault)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "fault {fault} did not return Err"
        );
        assert!(out.stdout.is_empty(), "fault {fault} emitted stdout");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_msg),
            "fault {fault} stderr mismatch: {stderr}"
        );
    }
    Ok(())
}
