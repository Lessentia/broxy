use super::*;

#[test]
fn raw_input_is_explicit_and_bad_bytes_never_report_success() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    std::fs::write(dir.join("input"), "not implicitly inherited")?;
    let out = cli(dir)
        .args(["run", "--raw", "--", "cat", "-"])
        .stdin(std::fs::File::open(dir.join("input"))?)
        .output()?;
    assert!(out.status.success() && out.stdout.is_empty());
    let out = cli(dir)
        .args(["run", "--stdin", "--", "touch", "marker"])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(!dir.join("marker").exists());
    let missing = cli(dir)
        .args(["run", "--raw", "--exec", "--", "./missing"])
        .output()?;
    assert_eq!(missing.status.code(), Some(127));
    assert!(missing.stdout.is_empty());
    assert_eq!(
        String::from_utf8(missing.stderr)?
            .matches("spawn command")
            .count(),
        1
    );
    let out = cli(dir)
        .args([
            "run",
            "--raw",
            "--shell",
            "--",
            "printf 'bad\\377' >&2; exit 9",
        ])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let error = String::from_utf8(out.stderr)?;
    assert!(error.contains("non-UTF-8") && !error.contains("offset") && error.contains("status 9"));
    Ok(())
}

#[test]
fn raw_streams_redact_across_read_boundaries_and_resolve_in_scope() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("broxy.sock"), daemon.client())?;
    let sha = "0123456789abcdef".repeat(4);
    let input = format!(
        "{}sk_li\x1b[32mve_0123456789abcdefghijklmnop\n{sha}\n",
        " ".repeat(16380)
    );
    std::fs::write(dir.join("tokens"), input)?;
    let mut cmd = cli(dir);
    let out = cmd
        .env("BROXY_SESSION_ID", "raw_test")
        .args([
            "run",
            "--raw",
            "--shell",
            "--",
            "cat tokens; cat tokens >&2",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, out.stderr);
    let text = String::from_utf8(out.stdout)?;
    assert!(text.contains("{{ref:sec_") && !text.contains("abcdefghijklmnop"));
    let handle = text.lines().last().ok_or("no SHA")?;
    assert!(handle.starts_with("{{ref:sha_"));
    let eq = |scope| {
        cli(dir)
            .env("BROXY_SESSION_ID", scope)
            .args(["eq", handle, &sha])
            .output()
    };
    assert!(eq("raw_test")?.status.success());
    assert!(!eq("other")?.status.success());
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn scanned_file_and_recovered_log_share_the_same_private_labels() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let line = r#"{"label":"Private Workstation","status":"reachable","hostname":"mintbox"}"#;
    let mut scan = cli(dir)
        .args(["scan", "--socket", "live"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    scan.stdin
        .take()
        .ok_or("missing input")?
        .write_all(line.as_bytes())?;
    let masked = success(scan.wait_with_output()?)?;
    assert!(!masked.contains("Private") && !masked.contains("mintbox"));
    assert_eq!(masked.matches("{{ref:sec_").count(), 2);
    let body = format!("{line}\n{}", "more\n".repeat(8000));
    let summary = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "printf", "%s", &body])
            .output()?,
    )?;
    let log = extract_log_ref(&summary).ok_or("missing log")?;
    let slice = success(
        cli(dir)
            .args(["log", "slice", "--socket", "live", "--raw", &log, "1..1"])
            .output()?,
    )?;
    assert_eq!(slice.trim(), masked.trim());
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}
