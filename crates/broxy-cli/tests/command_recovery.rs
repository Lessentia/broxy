//! End-to-end verification of 3-axis command recovery, fail-closed safe prefix salvage,
//! delivery-loss log_ref recovery, physical channel unavailability, and mandatory single-execution.

#[path = "command_recovery/delivery.rs"]
mod delivery;
#[path = "command_recovery/triage.rs"]
mod triage;

use std::{
    error::Error,
    fs::{self, File},
    io::{self, BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use broxy_proxy::{IpcRequest, send_ipc_request};
use serde_json::Value;

mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const FACT: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
const MARKER: &str = "SYNTHETIC_RECOVERY_FIXTURE_98765";
const SECRET_TOKEN: &str = concat!("sk_live_", "0123456789abcdefghijklmnop");
const TOK_KEY: &str = "token";
const SEC_KEY: &str = "secret";

fn cli(cwd: &Path, home: &Path, runtime: &Path, state: &Path, agent: bool) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("XDG_STATE_HOME", state)
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1")
        .env("BROXY_CHAT_ID", "command-recovery-test");
    if agent {
        cmd.env("BROXY_AGENT", "1");
    }
    cmd
}

struct AutoDaemonGuard<'a>(&'a Path);

impl Drop for AutoDaemonGuard<'_> {
    fn drop(&mut self) {
        let Ok(entries) = fs::read_dir(self.0) else {
            return;
        };
        for entry in entries.flatten() {
            let sock = entry.path().join("ipc");
            if sock.exists() {
                let _ = send_ipc_request(&sock, &IpcRequest::Shutdown);
                let until = Instant::now() + Duration::from_secs(5);
                while sock.exists() && Instant::now() < until {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
}

fn setup_dirs(
    base: &Path,
) -> Result<(
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
)> {
    let root = base.join("repo");
    let home = base.join("home");
    let runtime = base.join("run");
    let state = base.join("state");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    Ok((root, home, runtime, state))
}

fn preclosed_writer() -> io::Result<Stdio> {
    let (reader, writer) = io::pipe()?;
    drop(reader);
    Ok(writer.into())
}

fn extract_safe_summary(stderr: &str) -> Result<Option<Value>> {
    let Some(line) = stderr
        .lines()
        .find(|l| l.starts_with("broxy: safe_summary="))
    else {
        return Ok(None);
    };
    let json_text = line
        .strip_prefix("broxy: safe_summary=")
        .ok_or("missing safe_summary prefix")?;
    Ok(Some(serde_json::from_str(json_text)?))
}

fn extract_log_ref(text: &str) -> Option<String> {
    let start = text.find("{{ref:log_")?;
    let tail = text.get(start..)?;
    let end = tail.find("}}")? + 2;
    tail.get(..end).map(str::to_owned)
}

#[test]
fn scan_ipc_refusal_never_leaks_arbitrary_daemon_error_text() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let sock = runtime.join("scan-canary.sock");
    let listener = UnixListener::bind(&sock)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    const CANARY: &str = "CANARY_SCAN_DAEMON_TEXT_77";
    let srv = thread::spawn(move || -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_flag.load(Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    if line.contains("\"query\"") {
                        writeln!(
                            stream,
                            r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6","failure_reason.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#
                        )?;
                    } else {
                        writeln!(
                            stream,
                            r#"{{"status":"error","code":"malformed_json","message":"{CANARY}"}}"#
                        )?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });

    let mut proc = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_ID", "scan_canary")
        .args(["scan", "--socket", sock.to_str().ok_or("sock")?])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    proc.stdin.take().ok_or("stdin")?.write_all(b"hello\n")?;
    let out = proc.wait_with_output()?;
    stop.store(true, Ordering::Relaxed);
    srv.join().map_err(|_| "scan mock panicked")??;

    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        !stderr.contains(CANARY),
        "scan leaked daemon error: {stderr}"
    );
    assert!(stderr.contains("reason=malformed_json"), "{stderr}");
    assert!(stderr.contains("safe_summary=none"), "{stderr}");
    Ok(())
}

#[test]
fn split_multibyte_utf8_signal_distinction_and_raw_partial_stream_axes() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;

    // 1) Split 3-byte UTF-8 char ('猫' = \xe7\x8c\xab) across the 16384-byte read buffer boundary,
    //    followed by '\n' and invalid 0xff on the next line.
    let mut split_buf = FACT.as_bytes().to_vec();
    let pad_len = 16_383usize.saturating_sub(split_buf.len());
    split_buf.extend(std::iter::repeat_n(b'a', pad_len));
    split_buf.extend_from_slice("猫\n".as_bytes());
    split_buf.push(0xff);
    fs::write(root.join("split_utf8"), &split_buf)?;
    let split_marker = root.join("split-once");
    let split_script = format!("echo x >> '{}'; cat split_utf8", split_marker.display());
    let split_out = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &split_script])
        .output()?;
    assert_eq!(split_out.status.code(), Some(2));
    assert!(split_out.stdout.is_empty());
    assert_eq!(fs::read_to_string(&split_marker)?, "x\n");
    let split_err = String::from_utf8(split_out.stderr)?;
    assert!(
        split_err.contains("non-UTF-8 child output") && !split_err.contains("offset"),
        "unexpected split UTF-8 error: {split_err}"
    );
    assert!(split_err.contains("child=exit_zero(0)"), "{split_err}");
    let doc = extract_safe_summary(&split_err)?.ok_or("expected split UTF-8 triage salvage")?;
    assert_eq!(doc["total_lines"], 2);
    assert_eq!(doc["frames"][0]["code"], "E0308");

    // 2) Child external signal (SIGTERM) + invalid UTF-8 -> child=signal(15), never aborted_by_broxy!
    let sig_marker = root.join("sig-once");
    let sig_script = format!(
        "echo x >> '{}'; printf '%s\\377' '{FACT}'; kill -TERM $$",
        sig_marker.display()
    );
    let sig_out = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &sig_script])
        .output()?;
    assert_eq!(sig_out.status.code(), Some(2));
    assert!(sig_out.stdout.is_empty());
    assert_eq!(fs::read_to_string(&sig_marker)?, "x\n");
    let sig_err = String::from_utf8(sig_out.stderr)?;
    assert!(sig_err.contains("child=signal(15)"), "{sig_err}");
    assert!(!sig_err.contains("aborted_by_broxy"), "{sig_err}");

    // 3) --raw emits safe prefix on stdout, then hits malformed private JSON on stdout:
    //    must report stream=stdout, output=partial_stream without exact byte counts, zero secret leak,
    //    and child=exit_zero(0) when child already finished.
    let raw_partial_marker = root.join("raw-partial-once");
    let raw_partial_file = root.join("raw_partial");
    fs::write(
        &raw_partial_file,
        format!(
            "{}INFO ok\n{{\"{TOK_KEY}\": NaN, \"{SEC_KEY}\": \"{MARKER}\"}}\n",
            "safe row\n".repeat(2_500)
        ),
    )?;
    let raw_partial_script = format!(
        "echo x >> '{}'; cat '{}'",
        raw_partial_marker.display(),
        raw_partial_file.display()
    );
    let raw_partial = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--raw", "--shell", "--", &raw_partial_script])
        .output()?;
    assert_eq!(raw_partial.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&raw_partial_marker)?, "x\n");
    let raw_stdout = String::from_utf8(raw_partial.stdout)?;
    let raw_stderr = String::from_utf8(raw_partial.stderr)?;
    assert!(!raw_stdout.is_empty(), "expected partial delivered stdout");
    assert!(!raw_stdout.contains(MARKER) && !raw_stderr.contains(MARKER));
    assert!(raw_stderr.contains("output=partial_stream"), "{raw_stderr}");
    assert!(
        raw_stderr.contains("stream=stdout, safe_summary=none"),
        "{raw_stderr}"
    );
    assert!(!raw_stderr.contains("emitted_bytes"), "{raw_stderr}");
    assert!(raw_stderr.contains("reason=malformed_json"), "{raw_stderr}");
    assert!(raw_stderr.contains("safe_summary=none"), "{raw_stderr}");
    Ok(())
}
