//! Exercise the CLI at the process boundary with private state and native arguments.
#[path = "v02_cli/transactions.rs"]
mod transactions;
#[path = "v02_cli/usage.rs"]
mod usage;

use std::{
    error::Error,
    ffi::OsString,
    fs,
    os::unix::{ffi::OsStringExt, fs::PermissionsExt},
    path::Path,
    process::{Command, Output},
};

use proptest::prelude::*;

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

const COMMANDS: &[&str] = &[
    "run",
    "log",
    "ast",
    "scan",
    "proxy",
    "session",
    "feedback",
    "ca",
    "install",
    "uninstall",
    "doctor",
    "demo",
    "bench",
    "eq",
    "diff",
    "verify-file",
    "validate",
    "snapshot",
    "rollback",
    "burn",
    "stats",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn argv_matches_the_native_process(words in prop::collection::vec(prop_oneof![
        prop::sample::select(vec!["", " ", "a b", "\n", "é猫", ";", "|", ">", "--unsafe", "--help", "'", "\""])
            .prop_map(str::to_owned),
        "[a-z]{0,12}",
    ], 0..=12)) {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let recorder = dir.join("recorder");
        let script = "#!/bin/sh\n{ printf '%s\\0' \"$#\"; for word do printf '%s\\0' \"$word\"; done; } > \"$RECORD\"\nexit \"$(($# % 3))\"\n";
        // Create executable in a short-lived child so no thread in this test process holds a write fd (prevents ETXTBSY).
        let mk = Command::new("/bin/sh")
            .args(["-c", "printf '%s' \"$2\" > \"$1\" && chmod 700 \"$1\"", "mk"])
            .arg(&recorder)
            .arg(script)
            .status()?;
        prop_assert!(mk.success());
        let direct = Command::new(&recorder).args(&words).env("RECORD", dir.join("direct")).output()?;
        let wrapped = cli(dir).args(["run", "--"]).arg(&recorder).args(&words)
            .env("RECORD", dir.join("wrapped")).output()?;
        prop_assert_eq!(wrapped.status, direct.status, "{}", String::from_utf8_lossy(&wrapped.stderr));
        prop_assert_eq!(fs::read(dir.join("wrapped"))?, fs::read(dir.join("direct"))?);
    }
}

#[test]
fn native_paths_and_rejected_non_utf8_command() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let name = OsString::from_vec(vec![b'f', 0xff]);
    fs::write(dir.join(&name), b"{}")?;
    assert!(success(cli(dir).args(["validate", "json"]).arg(&name).output()?)?.contains("VALID"));
    for head in [
        &["run", "--snapshot", "absent", "--tx-dir", "tx", "--"][..],
        &["ast", "check", "--"],
    ] {
        let out = cli(dir).args(head).arg("echo").arg(&name).output()?;
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8(out.stderr)?.contains("UTF-8"));
        assert!(!dir.join("tx").exists());
    }
    Ok(())
}

#[test]
fn ordered_capture_outcomes_and_byte_cost() -> Result {
    use broxy_proxy::{IpcServer, SessionDaemon};
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let mut rng = 0x5555_aaaa_1234_9876u64;
    const ALPHA: &[u8] = b"bcdfgjklmnpqrstvwxz";
    let mut overflow_noise = String::with_capacity(11_500 * 80);
    for _ in 0..11_500 {
        for word_idx in 0..16 {
            if word_idx > 0 {
                overflow_noise.push(' ');
            }
            for _ in 0..4 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let idx =
                    usize::try_from(rng % u64::try_from(ALPHA.len()).unwrap_or(19)).unwrap_or(0);
                if let Some(&b) = ALPHA.get(idx) {
                    overflow_noise.push(char::from(b));
                }
            }
        }
        overflow_noise.push('\n');
    }
    fs::write(dir.join("overflow.log"), overflow_noise)?;
    for socket in ["absent", "live"] {
        let run = |words: &[&str]| {
            cli(dir)
                .args(["run", "--socket", socket, "--"])
                .args(words)
                .output()
        };
        assert_eq!(success(run(&["printf A; printf B >&2; printf C"])?)?, "ABC");
        assert_eq!(success(run(&["echo", "--unsafe"])?)?, "--unsafe\n");
        let numbers = run(&["seq", "1", "21"])?;
        assert_eq!(
            numbers.stdout,
            Command::new("seq").args(["1", "21"]).output()?.stdout
        );
        assert_eq!(numbers.stdout.len(), 54);
        for (script, status, reason) in [
            ("kill -TERM $$", 143, "signal 15"),
            ("exit 7", 7, "exit code 7"),
            (
                "i=0; while [ $i -lt 200 ]; do echo diagnostic; i=$((i+1)); done; exit 7",
                7,
                "exit code 7",
            ),
        ] {
            let out = run(&[script])?;
            assert_eq!(out.status.code(), Some(status));
            assert!(String::from_utf8(out.stdout)?.contains(reason));
        }
        let clipped = success(run(&["yes row | head -n 150000"])?)?;
        if socket == "absent" {
            assert!(clipped.contains("capture truncated") && clipped.len() < 4096);
        } else {
            assert!(
                clipped.contains("summary excerpt (full archive retained)")
                    && !clipped.contains("capture truncated")
                    && clipped.len() < 4096,
                "{clipped}"
            );
        }
        let overflow = success(run(&["cat", "overflow.log"])?)?;
        assert!(
            overflow.contains("capture truncated") && overflow.len() < 4096,
            "socket={socket}: {overflow}"
        );
        let binary = run(&["printf 'ok\\377'; exit 9"])?;
        assert_eq!(binary.status.code(), Some(2));
        assert!(binary.stdout.is_empty());
        let error = String::from_utf8(binary.stderr)?;
        assert!(
            error.contains("non-UTF-8") && !error.contains("offset") && error.contains("status 9")
        );
    }
    fs::write(dir.join("noexec"), "#!/bin/sh\n")?;
    for (program, code) in [("./noexec", 126), ("./missing", 127)] {
        assert_eq!(
            cli(dir)
                .args(["run", "--exec", "--", program])
                .status()?
                .code(),
            Some(code)
        );
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn version_advertises_compiled_capabilities() -> Result {
    let tmp = tempfile::tempdir()?;
    let suffix = if cfg!(any(feature = "exp-persona", feature = "exp-voice")) {
        ",experimental"
    } else {
        ""
    };
    let out = success(cli(tmp.path()).arg("--version").output()?)?;
    assert_eq!(
        out,
        format!(
            "broxy {} (proto=2, caps=mitm,tool_guard,sessions,cmd_ingest{suffix})\n",
            env!("CARGO_PKG_VERSION")
        )
    );
    Ok(())
}

#[test]
fn handoff_keeps_only_diagnostic_facts_without_a_session() -> Result {
    let tmp = tempfile::tempdir()?;
    let read = |raw: &str, flags: &[&str]| -> Result<Output> {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = cli(tmp.path())
            .env("BROXY_AGENT", "1")
            .arg("scan")
            .args(flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let _ = child.stdin.take().ok_or("stdin")?.write_all(raw.as_bytes());
        Ok(child.wait_with_output()?)
    };
    let first = "a".repeat(64);
    let second = "b".repeat(64);
    let payload = serde_json::json!([
        {"hostname":"Build-A","ip":"203.0.113.9","port":443,"status":"offline","sha256":first,
         "username":"private","file":"/home/private/file","api_key":"private","private":"private"},
        {"host":"build-a","ip":"2001:db8::10","sha256":second,"status":"private","error":"ETIMEDOUT"},
        {"label":"Desk","status":"reachable","ip":"203.0.113.9","sha256":first,"http":502}
    ]);
    let rendered = success(read(&payload.to_string(), &["--handoff"])?)?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&rendered)?,
        serde_json::json!([
            {"node":"host-1","address":"v4-1","port":443,"status":"offline","digest":"sha256-1"},
            {"node":"host-1","address":"v6-2","digest":"sha256-2","error":"ETIMEDOUT"},
            {"node":"host-2","address":"v4-1","status":"reachable","digest":"sha256-1","http":502}
        ])
    );
    for raw in [
        r#"{"secret":"private"}"#,
        r#"{"host":"private","port":70000}"#,
        r#"{"host":"private","host":"b"}"#,
        r#"[{"host":"ok"},{"status":"private"}]"#,
    ] {
        let failed = read(raw, &["--handoff"])?;
        assert!(!failed.status.success() && failed.stdout.is_empty());
        assert!(!String::from_utf8(failed.stderr)?.contains("private"));
    }
    for flags in [
        &["--handoff", "--rehydrate"][..],
        &["--handoff", "--socket", "no"],
        &["--rehydrate"],
    ] {
        assert!(!read("", flags)?.status.success());
    }
    assert!(tmp.path().read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn agent_diff_keeps_coordinates_without_echoing_credentials() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    fs::write(dir.join("a"), "host=alpha-8:443\nX-API-Key: k23\n")?;
    fs::write(dir.join("b"), "host=beta-9:8080\nX-API-Key: k55\n")?;
    let run = |agent: &str| {
        cli(dir)
            .env("BROXY_AGENT", agent)
            .args(["diff", "a", "b"])
            .output()
    };
    let output = run("1")?;
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout)?;
    for word in ["alpha-8", "beta-9", "k23", "k55"] {
        assert!(!text.contains(word));
    }
    for part in ["@@", ":443", ":8080", "{{ref:sec_"] {
        assert!(text.contains(part));
    }
    assert!(String::from_utf8(run("0")?.stdout)?.contains("alpha-8"));
    fs::write(dir.join("broken.toml"), "username = 'private' ???")?;
    let invalid = cli(dir)
        .env("BROXY_AGENT", "1")
        .args(["validate", "toml", "broken.toml"])
        .output()?;
    let text = String::from_utf8(invalid.stdout)?;
    assert_eq!(invalid.status.code(), Some(1));
    assert!(
        text.trim() == "INVALID (toml)" && !text.contains("line=") && !text.contains("private")
    );
    Ok(())
}
