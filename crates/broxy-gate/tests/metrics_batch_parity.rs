use broxy_gate::domain::ratchet::{Metrics, Table, add};
use serde_json::json;
use std::{
    collections::BTreeSet,
    fs,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "broxy-metrics-batch-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_bytes(repo: &Path, args: &[&str]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let out = Command::new("git").args(args).current_dir(repo).output()?;
    if !out.status.success() {
        return Err(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(out.stdout)
}

fn git_text(repo: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    Ok(String::from_utf8(git_bytes(repo, args)?)?)
}

fn write_rel(repo: &Path, rel: &str, bytes: &[u8]) -> TestResult {
    let full = repo.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, bytes)?;
    Ok(())
}

fn init_repo(repo: &Path) -> TestResult {
    let _ = git_text(repo, &["init", "-q"])?;
    Ok(())
}

fn commit_all(repo: &Path, message: &str) -> Result<String, Box<dyn std::error::Error>> {
    let _ = git_text(repo, &["add", "-A"])?;
    let _ = git_text(
        repo,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@localhost",
            "commit",
            "-qm",
            message,
        ],
    )?;
    Ok(git_text(repo, &["rev-parse", "HEAD"])?.trim().to_owned())
}

fn reference_worktree_table(repo: &Path) -> Result<Table, Box<dyn std::error::Error>> {
    let paths = git_text(
        repo,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--deduplicate",
            "--",
            "crates",
        ],
    )?;
    let mut totals = Table::new();
    for path in paths.split_terminator('\0').filter(|p| p.ends_with(".rs")) {
        let full = repo.join(path);
        if full.try_exists()? {
            add(&mut totals, path, &fs::read_to_string(full)?)?;
        }
    }
    Ok(totals)
}

fn reference_git_show_table(
    repo: &Path,
    commit: &str,
) -> Result<Table, Box<dyn std::error::Error>> {
    let paths = git_text(
        repo,
        &["ls-tree", "-rz", "--name-only", commit, "--", "crates"],
    )?;
    let mut totals = Table::new();
    for path in paths.split_terminator('\0').filter(|p| p.ends_with(".rs")) {
        let content = git_text(repo, &["show", &format!("{commit}:{path}")])?;
        add(&mut totals, path, &content)?;
    }
    Ok(totals)
}

fn reference_ratchet_json(
    repo: &Path,
    baseline: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let table = reference_worktree_table(repo)?;
    let commit = git_text(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{baseline}^{{commit}}"),
        ],
    )?;
    let baseline_sha = commit.trim();
    let old = reference_git_show_table(repo, baseline_sha)?;
    let zero = Metrics::default();
    let mut changes = Table::new();
    for key in table.keys().chain(old.keys()).collect::<BTreeSet<_>>() {
        changes.insert(
            key.clone(),
            table
                .get(key)
                .unwrap_or(&zero)
                .delta(old.get(key).unwrap_or(&zero)),
        );
    }
    let head_sha = git_text(repo, &["rev-parse", "--verify", "HEAD^{commit}"])?
        .trim()
        .to_owned();
    let tree_sha = git_text(
        repo,
        &["rev-parse", "--verify", &format!("{head_sha}^{{tree}}")],
    )?
    .trim()
    .to_owned();
    let dirty = !git_text(repo, &["status", "--porcelain", "--untracked-files=normal"])?
        .trim()
        .is_empty();
    let mut value = json!({
        "crates": table,
        "baseline": baseline_sha,
        "delta": changes,
    });
    if let Some(obj) = value.as_object_mut() {
        obj.insert("git_commit_sha".into(), json!(head_sha));
        obj.insert("git_tree_sha".into(), json!(tree_sha));
        obj.insert("git_dirty".into(), json!(dirty));
    }
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn populate_bulk_rs_files(repo: &Path, count: usize) -> TestResult {
    let body = "pub fn bulk_line() -> usize { 42 }\n".repeat(60);
    for idx in 0..count {
        let rel = format!("crates/bulk/src/domain/file_{idx:03}.rs");
        write_rel(repo, &rel, body.as_bytes())?;
    }
    Ok(())
}

fn real_git_path() -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("sh").args(["-c", "command -v git"]).output()?;
    if !out.status.success() {
        return Err("failed to resolve real git binary".into());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

fn broxy_gate_bin() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let bin_name = format!("broxy-gate{}", std::env::consts::EXE_SUFFIX);
    for dir in exe.ancestors().skip(1).take(5) {
        let candidate = dir.join(&bin_name);
        if candidate.is_file() && (fs::metadata(&candidate)?.permissions().mode() & 0o111) != 0 {
            return Ok(candidate);
        }
    }
    Err(format!("unable to locate {bin_name} near {}", exe.display()).into())
}

fn write_git_wrapper(dir: &Path, script: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let bin = dir.join("git");
    fs::write(&bin, script)?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
    Ok(bin)
}

fn populate_parity_fixture(repo: &Path, include_newline_names: bool) -> TestResult {
    write_rel(
        repo,
        "crates/a/src/domain/x.rs",
        b"pub fn x() {\n    let _ = \"unsafe\";\n    unsafe { let _ = 1; }\n}\n",
    )?;
    write_rel(
        repo,
        "crates/a/src/shell/y.rs",
        concat!("// fplint:", " allow(p1): fixture\npub fn y() {}\n").as_bytes(),
    )?;
    write_rel(repo, "crates/a/tests/z.rs", b"#[test]\nfn z() {}\n")?;
    write_rel(
        repo,
        "crates/a/src/domain/with space.rs",
        b"pub fn spaced() -> usize { 1 }\n",
    )?;
    write_rel(
        repo,
        "crates/a/src/shell/dir with spaces/nested file.rs",
        b"pub fn nested() -> usize { 2 }\n",
    )?;
    write_rel(
        repo,
        "crates/a/src/domain/привет_🦀.rs",
        "pub const GREETING: &str = \"привет 🦀\";\n".as_bytes(),
    )?;
    write_rel(repo, "crates/a/src/shell/empty.rs", b"")?;
    write_rel(
        repo,
        "crates/a/src/domain/\"quoted\".rs",
        b"fn double() {}\n",
    )?;
    write_rel(repo, "crates/a/src/shell/'quoted'.rs", b"fn single() {}\n")?;
    write_rel(
        repo,
        "crates/a/src/domain/no_newline.rs",
        b"pub fn no_nl() -> i32 { 7 }",
    )?;
    write_rel(
        repo,
        "crates/a/src/shell/crlf.rs",
        b"pub fn crlf() -> i32 {\r\n    3\r\n}\r\n",
    )?;
    write_rel(
        repo,
        "crates/a/Cargo.toml",
        b"[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
    )?;
    write_rel(repo, "crates/a/README.md", b"# ignored non-rs\n")?;
    if include_newline_names {
        write_rel(repo, "crates/a/src/domain/tab\tfile.rs", b"fn tab() {}\n")?;
        write_rel(
            repo,
            "crates/a/src/domain/line\nbreak.rs",
            b"pub fn nl_name() {}\n",
        )?;
        write_rel(
            repo,
            "crates/a/src/shell/cr\rfile.rs",
            b"pub fn cr_name() {}\n",
        )?;
    }
    populate_bulk_rs_files(repo, 150)?;
    Ok(())
}

#[test]
fn ratchet_baseline_matches_git_show_reference_byte_for_byte() -> TestResult {
    let tmp = TempDir::new("parity")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    init_repo(&repo)?;
    populate_parity_fixture(&repo, true)?;
    let base_sha = commit_all(&repo, "baseline with edge cases and 150+ files")?;

    write_rel(
        &repo,
        "crates/a/src/domain/x.rs",
        b"pub fn x() {\n    let _ = 1;\n}\n",
    )?;
    fs::remove_file(repo.join("crates/a/src/shell/crlf.rs"))?;
    write_rel(&repo, "crates/b/src/domain/lib.rs", b"pub fn b() {}\n")?;
    write_rel(
        &repo,
        "crates/b/src/shell/io.rs",
        b"pub fn io() {}\npub fn io2() {}\n",
    )?;
    let _ = commit_all(&repo, "second commit with delta")?;

    write_rel(
        &repo,
        "crates/b/src/shell/io.rs",
        b"pub fn io() {}\npub fn io2() {}\npub fn dirty() {}\n",
    )?;

    let out = Command::new(broxy_gate_bin()?)
        .args(["ratchet", "--baseline", &base_sha, "--json"])
        .current_dir(&repo)
        .output()?;
    assert!(
        out.status.success(),
        "ratchet failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected = reference_ratchet_json(&repo, &base_sha)?;
    assert_eq!(out.stdout, expected);
    Ok(())
}

#[test]
fn ratchet_baseline_uses_one_oid_batch_for_all_paths() -> TestResult {
    let real_git = real_git_path()?;
    let tmp = TempDir::new("invocations")?;
    let shim_dir = tmp.path().join("shim");
    fs::create_dir_all(&shim_dir)?;
    let log_file = tmp.path().join("git.log");
    let _ = write_git_wrapper(
        &shim_dir,
        concat!(
            "#!/bin/sh\n",
            "printf '%s\\n' \"$*\" >> \"$BROXY_TEST_GIT_LOG\"\n",
            "exec \"$BROXY_TEST_REAL_GIT\" \"$@\"\n",
        ),
    )?;
    let path_env = format!("{}:{}", shim_dir.display(), std::env::var("PATH")?);

    for (name, include_newline_names) in [("sha1", false), ("sha256", true)] {
        let repo = tmp.path().join(name);
        fs::create_dir_all(&repo)?;
        git_text(&repo, &["init", "-q", &format!("--object-format={name}")])?;
        populate_parity_fixture(&repo, include_newline_names)?;
        let base_sha = commit_all(&repo, "init")?;
        let _ = fs::remove_file(&log_file);

        let out = Command::new(broxy_gate_bin()?)
            .args(["ratchet", "--baseline", &base_sha, "--json"])
            .current_dir(&repo)
            .env("PATH", &path_env)
            .env("BROXY_TEST_REAL_GIT", &real_git)
            .env("BROXY_TEST_GIT_LOG", &log_file)
            .output()?;
        assert!(
            out.status.success(),
            "{name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let expected = reference_ratchet_json(&repo, &base_sha)?;
        assert_eq!(out.stdout, expected, "{name} JSON mismatch");

        let logged = fs::read_to_string(&log_file)?;
        let batch_calls = logged
            .lines()
            .filter(|line| *line == "cat-file --batch")
            .count();
        let show_calls = logged
            .lines()
            .filter(|line| line.starts_with("show "))
            .count();
        assert_eq!(batch_calls, 1, "{name} log:\n{logged}");
        assert_eq!(show_calls, 0, "{name} log:\n{logged}");
    }
    Ok(())
}

#[test]
fn ratchet_baseline_handles_commit_without_rs_files() -> TestResult {
    let tmp = TempDir::new("empty-baseline")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    init_repo(&repo)?;
    write_rel(&repo, "README.md", b"no crates yet\n")?;
    let empty_sha = commit_all(&repo, "no rs files")?;

    write_rel(&repo, "crates/a/src/domain/lib.rs", b"pub fn ok() {}\n")?;
    let _ = commit_all(&repo, "add crate a")?;

    let out = Command::new(broxy_gate_bin()?)
        .args(["ratchet", "--baseline", &empty_sha, "--json"])
        .current_dir(&repo)
        .output()?;
    assert!(
        out.status.success(),
        "empty baseline failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected = reference_ratchet_json(&repo, &empty_sha)?;
    assert_eq!(out.stdout, expected);
    Ok(())
}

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
        let out = Command::new(broxy_gate_bin()?)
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

    let out = Command::new(broxy_gate_bin()?)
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
            "user.email=test@localhost",
            "commit",
            "-qm",
            "commit containing gitlink",
        ],
    )?;
    let bad_sha = git_text(&repo, &["rev-parse", "HEAD"])?.trim().to_owned();

    let _ = git_text(&repo, &["rm", "--cached", path])?;
    let _ = commit_all(&repo, "clean head")?;

    let out = Command::new(broxy_gate_bin()?)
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
        let mut cmd = Command::new(broxy_gate_bin()?);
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
