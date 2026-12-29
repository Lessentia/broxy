//! End-to-end verification of `--raw` physical delivered-byte accounting (Blocker 5) and
//! bounded filter-refusal child settlement with separated signal/stop reporting (Blocker 6).

#[path = "capture_raw_and_abort/delivery.rs"]
mod delivery;

use std::{
    error::Error,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const SECRET_TOKEN: &str = concat!("sk_live_", "0123456789abcdefghijklmnop");
const TOK_KEY: &str = "token";

struct Dirs {
    root: PathBuf,
    home: PathBuf,
    runtime: PathBuf,
    state: PathBuf,
}

fn setup_dirs(base: &Path) -> Result<Dirs> {
    let root = base.join("repo");
    let home = base.join("usrdir");
    let runtime = base.join("run");
    let state = base.join("state");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    Ok(Dirs {
        root,
        home,
        runtime,
        state,
    })
}

fn cli(dirs: &Dirs, agent: bool) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(&dirs.root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &dirs.home)
        .env("XDG_RUNTIME_DIR", &dirs.runtime)
        .env("XDG_STATE_HOME", &dirs.state)
        .env("BROXY_SESSION_MODE", "manual")
        .env("BROXY_FEEDBACK", "0")
        .env("BROXY_EFFICIENCY", "0");
    if agent {
        cmd.env("BROXY_AGENT", "1");
    }
    cmd
}

fn pid_is_alive(pid: &str) -> Result<bool> {
    let status = Command::new("kill").args(["-0", pid.trim()]).status()?;
    Ok(status.success())
}

fn read_at_least(reader: &mut impl Read, min_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < min_bytes {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(chunk.get(..n).ok_or("invalid read slice")?);
    }
    Ok(buf)
}

type Delivery = (Option<i32>, Vec<u8>, Vec<u8>, Duration);

/// Spawns `broxy run --raw --stdin`, waits until `stdout` delivers at least `wait_stdout` bytes
/// and `stderr` delivers at least `wait_stderr` bytes, then releases the child via stdin EOF.
fn run_raw_synced(
    dirs: &Dirs,
    agent: bool,
    script: &str,
    wait_stdout: usize,
    wait_stderr: usize,
) -> Result<Delivery> {
    let mut proc = cli(dirs, agent)
        .args(["run", "--raw", "--stdin", "--shell", "--", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = proc.stdin.take().ok_or("missing stdin")?;
    let mut stdout = proc.stdout.take().ok_or("missing stdout")?;
    let mut stderr = proc.stderr.take().ok_or("missing stderr")?;

    let mut out_buf = read_at_least(&mut stdout, wait_stdout)?;
    let mut err_buf = read_at_least(&mut stderr, wait_stderr)?;
    let release_at = Instant::now();
    let _ = stdin.write_all(b"\n");
    drop(stdin);

    stdout.read_to_end(&mut out_buf)?;
    stderr.read_to_end(&mut err_buf)?;
    let status = proc.wait()?;
    Ok((status.code(), out_buf, err_buf, release_at.elapsed()))
}

#[test]
fn definitive_encoding_fault_does_not_wait_for_open_descriptors() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;
    for mode in [None, Some("--triage"), Some("--raw")] {
        let start = Instant::now();
        let output = cli(&dirs, true)
            .arg("run")
            .args(mode)
            .args(["--shell", "--", "printf '\\377'; exec sleep 6"])
            .output()?;
        let err = String::from_utf8(output.stderr)?;
        assert!(start.elapsed() < Duration::from_secs(4), "{mode:?} {err}");
        assert_eq!(output.status.code(), Some(2), "{err}");
        assert!(err.contains("stop_requested=true"), "{err}");
        assert!(err.contains("reason=invalid_utf8"), "{err}");
    }
    Ok(())
}

#[test]
fn eof_refusal_with_closed_fds_and_60s_child_bounds_wait_and_reaps_process() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;

    // 1) Blocker 6 exact reproducer: 533,400 ordinary bytes + unclosed private JSON,
    //    child closes both stdout and stderr and sleeps 60s. Must terminate promptly and kill child.
    let payload = format!(
        "{}{{\"{TOK_KEY}\":\"{SECRET_TOKEN}\"",
        "ordinary row!\n".repeat(38_100)
    );
    assert!(payload.len() > 533_000);
    fs::write(dirs.root.join("eof_overflow"), &payload)?;
    let pid_file = dirs.root.join("overflow.pid");
    let script = format!(
        "echo $$ > '{}'; cat eof_overflow; exec 1>&- 2>&-; exec sleep 60",
        pid_file.display()
    );
    let started = Instant::now();
    let out = cli(&dirs, true)
        .args(["run", "--shell", "--", &script])
        .output()?;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "EOF refusal hung for {elapsed:?}"
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr)?;
    assert!(!stderr.contains(SECRET_TOKEN), "secret leaked: {stderr}");
    assert!(stderr.contains("child=signal(9)"), "{stderr}");
    assert!(stderr.contains("stop_requested=true"), "{stderr}");
    assert!(stderr.contains("reason=malformed_json"), "{stderr}");
    assert!(!stderr.contains("aborted_by_broxy"), "{stderr}");
    let child_pid = fs::read_to_string(&pid_file)?;
    assert!(
        !pid_is_alive(&child_pid)?,
        "child pid {child_pid} left running!"
    );

    // 2) Single-pipe InvalidUtf8 + closed fds + 60s sleep: also bounded & killed.
    let utf8_pid = dirs.root.join("utf8.pid");
    let utf8_script = format!(
        "echo $$ > '{}'; printf 'ok\\n\\377'; exec 1>&- 2>&-; exec sleep 60",
        utf8_pid.display()
    );
    let started = Instant::now();
    let utf8_out = cli(&dirs, true)
        .args(["run", "--shell", "--", &utf8_script])
        .output()?;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(utf8_out.status.code(), Some(2));
    let utf8_err = String::from_utf8(utf8_out.stderr)?;
    assert!(utf8_err.contains("child=signal(9)"), "{utf8_err}");
    assert!(utf8_err.contains("stop_requested=true"), "{utf8_err}");
    assert!(!pid_is_alive(&fs::read_to_string(&utf8_pid)?)?);

    // 3) --raw EOF refusal + closed fds + 60s sleep: synchronized stdout delivery, bounded & killed.
    let raw_pid = dirs.root.join("raw.pid");
    let raw_script = format!(
        "echo $$ > '{}'; printf 'hello\\n'; exec 1>&-; read _; printf '\\377' >&2; exec 2>&-; exec sleep 60",
        raw_pid.display()
    );
    let (code, raw_out, raw_err_bytes, elapsed) = run_raw_synced(&dirs, true, &raw_script, 6, 0)?;
    assert!(
        elapsed < Duration::from_secs(5),
        "--raw EOF refusal hung for {elapsed:?}"
    );
    assert_eq!(code, Some(2));
    assert_eq!(raw_out, b"hello\n");
    let raw_err = String::from_utf8(raw_err_bytes)?;
    assert!(raw_err.contains("child=signal(9)"), "{raw_err}");
    assert!(raw_err.contains("stop_requested=true"), "{raw_err}");
    assert!(raw_err.contains("output=partial_stream"), "{raw_err}");
    assert!(
        raw_err.contains("stream=stdout, safe_summary=none"),
        "{raw_err}"
    );
    assert!(!raw_err.contains("emitted_bytes"), "{raw_err}");
    assert!(!pid_is_alive(&fs::read_to_string(&raw_pid)?)?);
    Ok(())
}

#[test]
fn ordinary_exit_status_and_mid_stream_signal_separation_hold() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;

    // 1) Post-EOF refusal where child exits shortly after closing fds: ordinary status preserved.
    let payload = format!(
        "{}{{\"{TOK_KEY}\":\"{SECRET_TOKEN}\"",
        "ordinary row!\n".repeat(38_100)
    );
    fs::write(dirs.root.join("eof_overflow"), &payload)?;
    let fast_nz = cli(&dirs, true)
        .args([
            "run",
            "--shell",
            "--",
            "cat eof_overflow; exec 1>&- 2>&-; sleep 0.02; exit 7",
        ])
        .output()?;
    assert_eq!(fast_nz.status.code(), Some(2));
    let fast_err = String::from_utf8(fast_nz.stderr)?;
    assert!(fast_err.contains("child=exit_nonzero(7)"), "{fast_err}");
    assert!(fast_err.contains("stop_requested=false"), "{fast_err}");

    // 2) Ordinary non-refusal command closing fds and working > eof_grace (400ms > 250ms) finishes cleanly.
    let done_marker = dirs.root.join("done.marker");
    let normal_script = format!(
        "printf 'ok\\n'; exec 1>&- 2>&-; sleep 0.4; printf 'done' > '{}'; exit 0",
        done_marker.display()
    );
    let normal = cli(&dirs, true)
        .args(["run", "--shell", "--", &normal_script])
        .output()?;
    assert!(
        normal.status.success(),
        "{}",
        String::from_utf8_lossy(&normal.stderr)
    );
    assert_eq!(normal.stdout, b"ok\n");
    assert_eq!(fs::read_to_string(&done_marker)?, "done");

    // 3) Mid-stream refusal with live child (>1 MiB open JSON + sleep 60): killed cleanly, separated axes.
    let huge = format!("{{\"msg\":\"{}\"}}", "a".repeat(2 * 1024 * 1024));
    fs::write(dirs.root.join("huge.json"), &huge)?;
    let live_pid = dirs.root.join("live.pid");
    let live_script = format!(
        "echo $$ > '{}'; cat huge.json; exec sleep 60",
        live_pid.display()
    );
    let started = Instant::now();
    let live = cli(&dirs, true)
        .args(["run", "--raw", "--shell", "--", &live_script])
        .output()?;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(live.status.code(), Some(2));
    let live_err = String::from_utf8(live.stderr)?;
    assert!(live_err.contains("child=signal(9)"), "{live_err}");
    assert!(live_err.contains("stop_requested=true"), "{live_err}");
    assert!(live_err.contains("reason=size_limit"), "{live_err}");
    assert!(!live_err.contains("aborted_by_broxy"), "{live_err}");
    assert!(!pid_is_alive(&fs::read_to_string(&live_pid)?)?);

    // 4) Mid-stream refusal where child kills itself with SIGKILL before Broxy parses it:
    //    never signed as aborted_by_broxy.
    let pre_sig = format!("{}{{\"{TOK_KEY}\": NaN}}\n", "safe row\n".repeat(4_000));
    fs::write(dirs.root.join("pre_sig"), &pre_sig)?;
    let ext_sig = cli(&dirs, true)
        .args(["run", "--raw", "--shell", "--", "cat pre_sig; kill -9 $$"])
        .output()?;
    assert_eq!(ext_sig.status.code(), Some(2));
    let ext_err = String::from_utf8(ext_sig.stderr)?;
    assert!(ext_err.contains("child=signal(9)"), "{ext_err}");
    assert!(!ext_err.contains("aborted_by_broxy"), "{ext_err}");
    Ok(())
}
