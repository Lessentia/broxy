#[path = "metrics_batch_parity/faults.rs"]
mod faults;
#[path = "metrics_batch_parity/reference.rs"]
mod reference;

use reference::reference_ratchet_json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Cargo provides the package's default binary even with a separate build directory.
const GATE_BIN: &str = env!(concat!("CARGO_BIN_EXE_", env!("CARGO_PKG_NAME")));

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
            "user.email=broxy-test",
            "commit",
            "-qm",
            message,
        ],
    )?;
    Ok(git_text(repo, &["rev-parse", "HEAD"])?.trim().to_owned())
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

    let out = Command::new(GATE_BIN)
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

        let out = Command::new(GATE_BIN)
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

    let out = Command::new(GATE_BIN)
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
