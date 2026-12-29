use super::*;

#[test]
fn raw_cross_stream_and_both_stream_emitted_bytes_match_delivered_without_telemetry() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;

    // 1a) Blocker 5 exact reproducer: 22,500 safe stdout bytes delivered, then 0xff on stderr.
    let safe_22500 = "safe row\n".repeat(2_500);
    assert_eq!(safe_22500.len(), 22_500);
    fs::write(dirs.root.join("safe_22500"), &safe_22500)?;
    let (code, out_bytes, err_bytes, _) = run_raw_synced(
        &dirs,
        false,
        "cat safe_22500; exec 1>&-; read _; printf '\\377' >&2",
        22_500,
        0,
    )?;
    assert_eq!(code, Some(2));
    assert_eq!(out_bytes.len(), 22_500);
    let stderr = String::from_utf8(err_bytes)?;
    assert!(stderr.contains("output=partial_stream"), "{stderr}");
    assert!(
        stderr.contains("stream=stdout, safe_summary=none"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("emitted_bytes") && !stderr.contains("22500"),
        "{stderr}"
    );
    assert!(stderr.contains("child=exit_zero(0)"), "{stderr}");
    assert!(stderr.contains("stop_requested=false"), "{stderr}");
    assert!(!stderr.contains("output=refused_none"), "{stderr}");

    // 1b) Open-stdout variant (StreamScanner lookahead holds trailing bytes until EOF):
    //     refusal reports partial stdout without echoing exact delivered byte counts.
    let (code, open_out, open_err_bytes, _) = run_raw_synced(
        &dirs,
        false,
        "cat safe_22500; read _; printf '\\377' >&2",
        16_384,
        0,
    )?;
    assert_eq!(code, Some(2));
    assert!(open_out.len() >= 16_384 && open_out.len() <= 22_500);
    let open_err = String::from_utf8(open_err_bytes)?;
    assert!(open_err.contains("output=partial_stream"), "{open_err}");
    assert!(
        open_err.contains("stream=stdout, safe_summary=none"),
        "{open_err}"
    );
    assert!(
        !open_err.contains("emitted_bytes") && !open_err.contains(&open_out.len().to_string()),
        "{open_err}"
    );

    // 2) Reverse cross-stream: safe stderr bytes delivered, then 0xff on stdout.
    let stderr_safe = "warn-line\n".repeat(100);
    fs::write(dirs.root.join("stderr_safe"), &stderr_safe)?;
    let (code, rev_out, rev_err_bytes, _) = run_raw_synced(
        &dirs,
        false,
        "cat stderr_safe >&2; exec 2>&-; read _; printf '\\377'",
        0,
        stderr_safe.len(),
    )?;
    assert_eq!(code, Some(2));
    assert!(rev_out.is_empty());
    let rev_err = String::from_utf8(rev_err_bytes)?;
    let (rev_prefix, rev_receipt) = rev_err
        .split_once("broxy: ")
        .ok_or_else(|| format!("missing broxy receipt in {rev_err}"))?;
    assert_eq!(rev_prefix.len(), stderr_safe.len());
    assert!(
        rev_receipt.contains("output=partial_stream"),
        "{rev_receipt}"
    );
    assert!(
        rev_receipt.contains("stream=stderr, safe_summary=none"),
        "{rev_receipt}"
    );
    assert!(
        !rev_receipt.contains("emitted_bytes")
            && !rev_receipt.contains(&rev_prefix.len().to_string()),
        "{rev_receipt}"
    );

    // 3) Both streams deliver redacted output before stderr fault; secret stays redacted.
    let secret_stdout = format!("ok {TOK_KEY}={SECRET_TOKEN}\n");
    let secret_stderr = format!("err {TOK_KEY}={SECRET_TOKEN}\n{}", "pad-err\n".repeat(100));
    fs::write(dirs.root.join("sec_out"), &secret_stdout)?;
    fs::write(dirs.root.join("sec_err"), &secret_stderr)?;
    let (code, both_out_bytes, both_err_bytes, _) = run_raw_synced(
        &dirs,
        false,
        "cat sec_out; exec 1>&-; cat sec_err >&2; read _; printf '\\377' >&2",
        10,
        100,
    )?;
    assert_eq!(code, Some(2));
    let both_stdout = String::from_utf8(both_out_bytes)?;
    let both_stderr = String::from_utf8(both_err_bytes)?;
    assert!(!both_stdout.contains(SECRET_TOKEN) && !both_stderr.contains(SECRET_TOKEN));
    assert!(both_stdout.contains("{{ref:sec_"), "{both_stdout}");
    let (prefix_err, receipt) = both_stderr
        .split_once("broxy: ")
        .ok_or_else(|| format!("missing broxy receipt in {both_stderr}"))?;
    assert!(prefix_err.contains("{{ref:sec_"), "{prefix_err}");
    assert!(!both_stdout.is_empty() && !prefix_err.is_empty());
    assert!(receipt.contains("output=partial_stream"), "{receipt}");
    assert!(
        receipt.contains("stream=both, safe_summary=none"),
        "{receipt}"
    );
    assert!(!receipt.contains("emitted_bytes"), "{receipt}");
    Ok(())
}

#[test]
fn raw_agent_transform_and_dev_full_count_real_delivered_bytes() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;

    // 1) Agent mode transforms $REPO, $HOME, and compacts handles on BOTH streams with telemetry OFF.
    let sha = "0123456789abcdef".repeat(4);
    let repo_line = format!(
        "{}/alpha.rs\n{}/beta.rs\n{sha}\n",
        dirs.root.display(),
        dirs.home.display()
    );
    let err_line = format!("{}/warn.log\n{}", dirs.root.display(), "note\n".repeat(150));
    fs::write(dirs.root.join("agent_out"), &repo_line)?;
    fs::write(dirs.root.join("agent_err"), &err_line)?;
    let (code, agent_out_bytes, agent_err_bytes, _) = run_raw_synced(
        &dirs,
        true,
        "cat agent_out; exec 1>&-; cat agent_err >&2; read _; printf '\\377' >&2",
        30,
        100,
    )?;
    assert_eq!(code, Some(2));
    let stdout = String::from_utf8(agent_out_bytes)?;
    let stderr = String::from_utf8(agent_err_bytes)?;
    assert!(
        stdout.starts_with("$REPO/alpha.rs\n$HOME/beta.rs\n{{ref:sha_"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("|len="),
        "agent view must compact handles: {stdout}"
    );
    assert!(
        !stdout.contains(&dirs.root.display().to_string()),
        "{stdout}"
    );
    assert!(stdout.len() < repo_line.len());
    let (prefix_err, receipt) = stderr
        .split_once("broxy: ")
        .ok_or_else(|| format!("missing broxy receipt in {stderr}"))?;
    assert!(prefix_err.starts_with("$REPO/warn.log\n"), "{prefix_err}");
    assert!(
        !prefix_err.contains(&dirs.root.display().to_string()),
        "{prefix_err}"
    );
    assert!(prefix_err.len() < err_line.len());
    assert!(receipt.contains("output=partial_stream"), "{receipt}");
    assert!(
        receipt.contains("stream=both, safe_summary=none"),
        "{receipt}"
    );
    assert!(!receipt.contains("emitted_bytes"), "{receipt}");

    // 2) Redirected to /dev/full + filter fault -> 0 delivered bytes -> output=refused_none!
    #[cfg(target_os = "linux")]
    {
        fs::write(
            dirs.root.join("full_bad_json"),
            format!(
                "{}{{\"{TOK_KEY}\":\"{SECRET_TOKEN}\",\"bad\":NaN}}\n",
                "safe row\n".repeat(2_500)
            ),
        )?;
        for script in [
            "cat full_bad_json",
            "cat agent_out; exec 1>&-; printf '\\377' >&2",
            "printf x; exec 1>&-; sleep 0.25; printf '\\377' >&2",
        ] {
            let out = cli(&dirs, true)
                .args(["run", "--raw", "--shell", "--", script])
                .stdout(Stdio::from(File::options().write(true).open("/dev/full")?))
                .stderr(Stdio::piped())
                .output()?;
            assert_eq!(out.status.code(), Some(2), "{script}");
            let err = String::from_utf8(out.stderr)?;
            assert!(!err.contains(SECRET_TOKEN), "leaked secret: {err}");
            let refusal_line = err
                .lines()
                .find(|l| l.contains("protection=refused"))
                .ok_or_else(|| format!("missing refusal line in {err}"))?;
            assert!(
                refusal_line.contains("output=refused_none"),
                "expected refused_none on /dev/full for {script}: {refusal_line}"
            );
            assert!(
                !refusal_line.contains("emitted_bytes="),
                "positive emitted_bytes on /dev/full for {script}: {refusal_line}"
            );
        }
    }

    // 3) Ordinary `--raw` contract preserved: independent streams, redaction, exit code kept.
    let ok = cli(&dirs, true)
        .args([
            "run",
            "--raw",
            "--shell",
            "--",
            "cat agent_out; printf 'err-note\\n' >&2; exit 7",
        ])
        .output()?;
    assert_eq!(ok.status.code(), Some(7));
    let ok_stdout = String::from_utf8(ok.stdout)?;
    assert!(
        ok_stdout.starts_with("$REPO/alpha.rs\n$HOME/beta.rs\n{{ref:sha_"),
        "{ok_stdout}"
    );
    assert_eq!(String::from_utf8(ok.stderr)?, "err-note\n");
    Ok(())
}
