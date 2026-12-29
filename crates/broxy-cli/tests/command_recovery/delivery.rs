use super::*;

#[test]
fn delivery_losses_recover_log_ref_preserve_non_agent_and_never_promise_dead_channels() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    let big_log = format!("{FACT}{}", "ordinary build row\n".repeat(2_000));
    fs::write(root.join("big_log"), &big_log)?;

    // 1) Agent mode + Auto daemon + ReaderClosed (stdout dropped early):
    //    - Child runs ONCE, exit code stays 0, stderr surfaces valid log_ref,
    //      and `broxy log triage <log_ref>` recovers E0308 with ZERO re-execution!
    let ep_marker = root.join("epipe-auto-once");
    let ep_script = format!("echo x >> '{}'; cat big_log", ep_marker.display());
    let child = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["run", "--shell", "--", &ep_script])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .spawn()?;
    let ep_out = child.wait_with_output()?;
    assert!(ep_out.status.success(), "ReaderClosed must preserve exit 0");
    assert_eq!(fs::read_to_string(&ep_marker)?, "x\n");
    let ep_err = String::from_utf8(ep_out.stderr)?;
    assert!(ep_err.contains("child=exit_zero(0)"), "{ep_err}");
    assert!(ep_err.contains("protection=ok"), "{ep_err}");
    assert!(ep_err.contains("output=reader_closed"), "{ep_err}");
    let log_ref = extract_log_ref(&ep_err).ok_or_else(|| format!("missing log_ref in {ep_err}"))?;

    let recovered = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["log", "triage", &log_ref])
        .output()?;
    assert!(
        recovered.status.success(),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    let triage_doc: Value = serde_json::from_slice(&recovered.stdout)?;
    assert_eq!(triage_doc["frames"][0]["code"], "E0308");
    assert_eq!(
        fs::read_to_string(&ep_marker)?,
        "x\n",
        "recovery must NEVER rerun child!"
    );

    // 2) Agent mode + Offline (manual) + ReaderClosed: NEVER promotes spoofed literal log handle!
    let spoof_marker = root.join("epipe-offline-once");
    let fake_handle = concat!("{{", "ref:log_0123456789abcdef}}");
    fs::write(root.join("spoof_file"), format!("{fake_handle} ok\n"))?;
    let spoof_script = format!("echo x >> '{}'; cat spoof_file", spoof_marker.display());
    let spoof_out = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &spoof_script])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(spoof_out.status.success());
    assert_eq!(fs::read_to_string(&spoof_marker)?, "x\n");
    let spoof_err = String::from_utf8(spoof_out.stderr)?;
    assert!(spoof_err.contains("child=exit_zero(0)"), "{spoof_err}");
    assert!(spoof_err.contains("output=reader_closed"), "{spoof_err}");
    assert!(
        !spoof_err.contains("log_ref="),
        "offline mode must never promise log_ref: {spoof_err}"
    );

    // 3) Non-agent mode + ReaderClosed: strict POSIX quiet stderr preserved!
    let quiet_marker = root.join("epipe-nonagent-once");
    let quiet_script = format!("echo x >> '{}'; cat big_log", quiet_marker.display());
    let quiet_out = cli(&root, &home, &runtime, &state, false)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["run", "--shell", "--", &quiet_script])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(quiet_out.status.success());
    assert_eq!(fs::read_to_string(&quiet_marker)?, "x\n");
    assert!(
        quiet_out.stderr.is_empty(),
        "non-agent ReaderClosed must keep stderr empty"
    );

    // 4) Linux WriteFault (/dev/full) on stdout with live daemon -> exit 2 + child=exit_zero(0) +
    //    log_ref recovery without rerun, AND physically unavailable dual channels never promise!
    #[cfg(target_os = "linux")]
    {
        let full_marker = root.join("enospc-auto-once");
        let full_script = format!("echo x >> '{}'; cat big_log", full_marker.display());
        let full_out = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "auto")
            .args(["run", "--shell", "--", &full_script])
            .stdout(File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(full_out.status.code(), Some(2));
        assert_eq!(fs::read_to_string(&full_marker)?, "x\n");
        let full_err = String::from_utf8(full_out.stderr)?;
        assert!(
            full_err.contains("broxy: stdout output failed:"),
            "{full_err}"
        );
        assert!(full_err.contains("os error 28"), "{full_err}");
        assert!(full_err.contains("child=exit_zero(0)"), "{full_err}");
        assert!(full_err.contains("protection=ok"), "{full_err}");
        assert!(full_err.contains("output=write_fault"), "{full_err}");
        let full_ref =
            extract_log_ref(&full_err).ok_or_else(|| format!("missing log_ref: {full_err}"))?;
        let full_rec = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "auto")
            .args(["log", "slice", &full_ref, "1..1"])
            .output()?;
        assert!(full_rec.status.success());
        assert!(String::from_utf8(full_rec.stdout)?.contains("E0308"));
        assert_eq!(fs::read_to_string(&full_marker)?, "x\n");

        // Physically unavailable channels (stdout=/dev/full + stderr=/dev/full, and both preclosed):
        // must finish once, never hang, never panic, never lie.
        for (label, use_full, expected_code) in
            [("both-preclosed", false, 0), ("both-enospc", true, 2)]
        {
            let dead_marker = root.join(format!("dead-{label}"));
            let dead_script = format!("echo x >> '{}'; cat big_log", dead_marker.display());
            let (out_fd, err_fd) = if use_full {
                (
                    Stdio::from(File::options().write(true).open("/dev/full")?),
                    Stdio::from(File::options().write(true).open("/dev/full")?),
                )
            } else {
                (preclosed_writer()?, preclosed_writer()?)
            };
            let status = cli(&root, &home, &runtime, &state, true)
                .env("BROXY_SESSION_MODE", "manual")
                .args(["run", "--shell", "--", &dead_script])
                .stdout(out_fd)
                .stderr(err_fd)
                .status()?;
            assert_eq!(status.code(), Some(expected_code), "{label}");
            assert_eq!(fs::read_to_string(&dead_marker)?, "x\n", "{label}");
        }
    }

    // Verify efficiency1-reasons telemetry still reports delivery_reader_closed cleanly.
    let eff = cli(&root, &home, &runtime, &state, true)
        .args(["feedback", "efficiency"])
        .output()?;
    assert!(eff.status.success());
    let report: Value = serde_json::from_slice(&eff.stdout)?;
    assert_eq!(
        report["last_7_days"]["metrics"]["reasons_status"],
        "complete"
    );
    assert!(
        report["last_7_days"]["reasons"]["child_zero_failure_reasons"]["delivery_reader_closed"]
            .as_u64()
            .unwrap_or(0)
            >= 3
    );
    Ok(())
}
