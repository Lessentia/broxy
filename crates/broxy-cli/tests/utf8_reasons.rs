use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const NAME: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-utf8.json");

fn cli(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_clear()
        .current_dir(home)
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", home)
        .env("BROXY_AGENT", "1")
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1");
    cmd
}

fn report(home: &Path) -> TestResult<Value> {
    let out = cli(home).args(["feedback", "efficiency"]).output()?;
    assert!(out.status.success(), "{:?}", out.stderr);
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn refuse(home: &Path, flags: &[&str], body: &str) -> TestResult {
    let script = format!("printf x >> marker; {body}");
    let out = cli(home)
        .arg("run")
        .args(flags)
        .args(["--", "sh", "-c", &script])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let receipt = String::from_utf8(out.stderr)?;
    assert!(receipt.contains("reason=invalid_utf8"), "{receipt}");
    assert!(!receipt.contains("unclosed"));
    Ok(())
}

#[test]
fn stdout_stderr_raw_and_overflow_count_the_first_refusal_once() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    for flags in [&[][..], &["--raw"], &["--raw", "--stdin"]] {
        refuse(home, flags, r"printf '\377'")?;
        refuse(home, flags, r"printf '\342\202' >&2")?;
        refuse(home, flags, r"printf '\342\050' >&2")?;
        refuse(home, flags, r"printf '\360\237\220'")?;
    }
    let mut data = b"ok\n".repeat(broxy_logzoom::domain::window::CAPTURE_BYTES / 3 + 100);
    data.extend_from_slice(b"unclosed");
    fs::write(home.join("big"), data)?;
    refuse(home, &[], r"cat big; printf '\377'")?;
    refuse(home, &["--triage"], r"cat big; printf '\302'; exit 7")?;
    assert_eq!(fs::read(home.join("marker"))?, vec![b'x'; 14]);
    let rep = report(home)?;
    for window in ["last_7_days", "last_30_days"] {
        let row = &rep[window];
        let reasons = &row["reasons"];
        assert_eq!(row["counts"]["stage"]["invalid_utf8"], 14);
        assert_eq!(reasons["failure_reasons"], json!({"invalid_utf8":14}));
        assert_eq!(
            reasons["child_zero_failure_reasons"],
            json!({"invalid_utf8":13})
        );
        assert_eq!(
            reasons["invalid_utf8"],
            json!({"invalid_sequence":7, "incomplete_eof":7})
        );
        assert_eq!(
            reasons["child_zero_invalid_utf8"],
            json!({"invalid_sequence":7, "incomplete_eof":6})
        );
        assert_eq!(row["metrics"]["child_zero_protection_refusals"], 13);
        assert_eq!(row["metrics"]["reasons_status"], "complete");
    }
    Ok(())
}

#[test]
fn mixed_versions_and_fallback_never_relabel_legacy_failures() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    let state = home.join(".local/state/broxy/feedback");
    refuse(home, &[], r"printf '\377'")?;
    let path = state.join(NAME);
    fs::remove_file(&path)?;
    let old = report(home)?;
    let legacy = &old["last_7_days"]["reasons"];
    assert_eq!(legacy["failure_reasons"]["invalid_utf8"], 1);
    assert!(legacy.get("invalid_utf8").is_none());
    assert!(legacy.get("child_zero_invalid_utf8").is_none());
    assert!(!path.exists());

    let lock = File::open(&state)?;
    lock.try_lock()?;
    refuse(home, &["--raw"], r"printf '\300' >&2")?;
    drop(lock);
    refuse(home, &[], r"printf '\360'")?;

    let rep = report(home)?;
    let row = &rep["last_7_days"];
    assert_eq!(row["storage"]["reasons"]["fallback_writes"], 1);
    assert_eq!(row["reasons"]["failure_reasons"]["invalid_utf8"], 3);
    assert_eq!(
        row["reasons"]["invalid_utf8"],
        json!({"invalid_sequence":1, "incomplete_eof":1})
    );
    assert_eq!(fs::read(home.join("marker"))?, b"xxx");

    let saved: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let day = saved
        .as_object()
        .and_then(|m| m.values().next())
        .ok_or("missing day")?;
    fs::write(&path, format!(r#"{{"0":{day},"0":{day}}}"#))?;
    let bad = cli(home).args(["feedback", "efficiency"]).output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());
    Ok(())
}

#[test]
fn scan_classifies_closed_input_without_counting_valid_sequences() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path();
    for (data, code) in [(&b"\xc0"[..], 2), (&b"\xc2"[..], 2), ("猫".as_bytes(), 0)] {
        let mut child = cli(home)
            .arg("scan")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        child.stdin.take().ok_or("missing input")?.write_all(data)?;
        assert_eq!(child.wait()?.code(), Some(code));
    }
    let rep = report(home)?;
    let reasons = &rep["last_7_days"]["reasons"];
    assert_eq!(reasons["failure_reasons"]["invalid_utf8"], 2);
    assert_eq!(
        reasons["invalid_utf8"],
        json!({"invalid_sequence":1, "incomplete_eof":1})
    );
    assert_eq!(
        reasons["child_zero_invalid_utf8"],
        json!({"invalid_sequence":0, "incomplete_eof":0})
    );
    Ok(())
}
