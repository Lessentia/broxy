use super::*;

#[test]
fn command_errors_omit_offsets_and_private_values() -> TestResult {
    // 3. `broxy scan` on invalid UTF-8 must not echo byte offsets.
    let tmp = tempfile::tempdir()?;
    let mut child = broxy_cmd(tmp.path())
        .arg("scan")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&[b'a', b'b', 0xff, b'c'])?;
    }
    let out = child.wait_with_output()?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("index") && !stderr.contains("byte") && !stderr.contains('2'),
        "scan UTF-8 error echoed offset: {stderr}"
    );

    // 4. `broxy validate` on two different-length invalid files produces identical static output (no offset/echo).
    let bad_short = tmp.path().join("short.toml");
    let bad_long = tmp.path().join("long.toml");
    fs::write(&bad_short, concat!("sec", "ret = 'aaa' ???\n"))?;
    fs::write(
        &bad_long,
        concat!("sec", "ret = 'aaaaaaaaaaaaaaaaaaaaaa' ???\n"),
    )?;
    for agent_val in ["0", "1"] {
        let out_s = broxy_cmd(tmp.path())
            .env("BROXY_AGENT", agent_val)
            .args(["validate", "toml"])
            .arg(&bad_short)
            .output()?;
        let out_l = broxy_cmd(tmp.path())
            .env("BROXY_AGENT", agent_val)
            .args(["validate", "toml"])
            .arg(&bad_long)
            .output()?;
        assert_eq!(out_s.status.code(), Some(1));
        assert_eq!(out_l.status.code(), Some(1));
        assert_eq!(
            out_s.stdout, out_l.stdout,
            "validate stdout leaked length/offset (agent={agent_val})"
        );
        let txt = String::from_utf8_lossy(&out_s.stdout);
        assert!(
            !txt.contains("line") && !txt.contains("column") && !txt.contains("aaa"),
            "validate output leaked location/content: {txt}"
        );
    }

    // 5. `broxy run` on non-UTF-8 child output must not leak exact byte offset in --raw or default
    //    mode, while preserving PR #16 3-axis refusal receipts and closed-prefix triage salvage.
    let run_s = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args([
            "run",
            "--raw",
            "--shell",
            "--",
            "printf 'a\\377' >&2; exit 9",
        ])
        .output()?;
    let run_l = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args([
            "run",
            "--raw",
            "--shell",
            "--",
            "printf 'aaaaaaaaaaaa\\377' >&2; exit 9",
        ])
        .output()?;
    assert_eq!(run_s.status.code(), Some(2));
    assert_eq!(run_l.status.code(), Some(2));
    assert_eq!(
        run_s.stderr, run_l.stderr,
        "run --raw non-UTF-8 stderr leaked byte offset"
    );
    let run_err = String::from_utf8_lossy(&run_s.stderr);
    assert!(
        run_err.contains("non-UTF-8 child output")
            && !run_err.contains("offset")
            && run_err.contains("child=exit_nonzero(9)")
            && run_err.contains("status 9")
            && run_err.contains("protection=refused")
            && run_err.contains("stage=invalid_utf8")
            && run_err.contains("reason=invalid_utf8"),
        "unexpected run --raw non-UTF-8 stderr: {run_err}"
    );

    let def_s = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--shell", "--", "printf 'a\\377'; exit 9"])
        .output()?;
    let def_l = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--shell", "--", "printf 'aaaaaaaaaaaa\\377'; exit 9"])
        .output()?;
    assert_eq!(def_s.status.code(), Some(2));
    assert_eq!(def_l.status.code(), Some(2));
    assert!(def_s.stdout.is_empty() && def_l.stdout.is_empty());
    assert_eq!(
        def_s.stderr, def_l.stderr,
        "run default non-UTF-8 stderr leaked byte offset"
    );
    let def_err = String::from_utf8_lossy(&def_s.stderr);
    assert!(
        def_err.contains("non-UTF-8 child output")
            && !def_err.contains("offset")
            && def_err.contains("child=exit_nonzero(9)")
            && def_err.contains("output=refused_none")
            && def_err.contains("safe_summary=none"),
        "unexpected run default non-UTF-8 stderr: {def_err}"
    );

    let fact = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
    let salv_a = tmp.path().join("salv_short.bin");
    let salv_b = tmp.path().join("salv_long.bin");
    fs::write(&salv_a, [fact.as_bytes(), b"x\xff"].concat())?;
    fs::write(
        &salv_b,
        [fact.as_bytes(), b"xxxxxxxxxxxxxxxxxxxx\xff"].concat(),
    )?;
    let sa = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("BROXY_AGENT", "1")
        .args(["run", "--", "cat"])
        .arg(&salv_a)
        .output()?;
    let sb = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("BROXY_AGENT", "1")
        .args(["run", "--", "cat"])
        .arg(&salv_b)
        .output()?;
    assert_eq!(sa.status.code(), Some(2));
    assert_eq!(sb.status.code(), Some(2));
    assert!(sa.stdout.is_empty() && sb.stdout.is_empty());
    assert_eq!(
        sa.stderr, sb.stderr,
        "salvaged non-UTF-8 stderr leaked byte offset"
    );
    let salv_err = String::from_utf8_lossy(&sa.stderr);
    assert!(
        salv_err.contains("non-UTF-8 child output")
            && !salv_err.contains("offset")
            && !salv_err.contains("safe_prefix_lines")
            && salv_err.contains("output=partial_safe_summary")
            && salv_err.contains("safe_summary=triage_prefix")
            && salv_err.contains("E0308"),
        "unexpected salvaged non-UTF-8 stderr: {salv_err}"
    );

    // Refusal line must stay invariant across different prefix line counts and different
    // --raw delivered byte counts while preserving safe_summary and real stream delivery.
    let salv_more = tmp.path().join("salv_more_lines.bin");
    fs::write(
        &salv_more,
        [fact.as_bytes(), b"ok1\nok2\nok3\nx\xff"].concat(),
    )?;
    let sc = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("BROXY_AGENT", "1")
        .args(["run", "--", "cat"])
        .arg(&salv_more)
        .output()?;
    assert_eq!(sc.status.code(), Some(2));
    assert!(sc.stdout.is_empty());
    let sc_err = String::from_utf8_lossy(&sc.stderr);
    assert_eq!(
        salv_err.lines().next(),
        sc_err.lines().next(),
        "triage refusal line varied with prefix line count"
    );
    assert!(
        sc_err.contains("broxy: safe_summary=") && sc_err.contains("E0308"),
        "expected safe_summary preserved: {sc_err}"
    );

    let raw_part_a = tmp.path().join("raw_part_a.txt");
    let raw_part_b = tmp.path().join("raw_part_b.txt");
    let bad_tail = concat!("INFO ok\n{\"tok", "en\": NaN}\n");
    fs::write(
        &raw_part_a,
        format!("{}{bad_tail}", "safe row\n".repeat(2_200)),
    )?;
    fs::write(
        &raw_part_b,
        format!("{}{bad_tail}", "safe row\n".repeat(3_800)),
    )?;
    let ra = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--raw", "--", "cat"])
        .arg(&raw_part_a)
        .output()?;
    let rb = broxy_cmd(tmp.path())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .args(["run", "--raw", "--", "cat"])
        .arg(&raw_part_b)
        .output()?;
    assert_eq!(ra.status.code(), Some(2));
    assert_eq!(rb.status.code(), Some(2));
    assert!(!ra.stdout.is_empty() && rb.stdout.len() > ra.stdout.len());
    assert_eq!(
        ra.stderr, rb.stderr,
        "--raw partial_stream refusal stderr varied with delivered byte count"
    );
    let ra_err = String::from_utf8_lossy(&ra.stderr);
    assert!(
        ra_err.contains("output=partial_stream")
            && ra_err.contains("stream=stdout, safe_summary=none")
            && ra_err.contains("reason=malformed_json")
            && !ra_err.contains("emitted_bytes"),
        "unexpected --raw partial_stream refusal stderr: {ra_err}"
    );

    // 6. `broxy contour serve --sink <invalid>` must not echo raw sink input.
    let bad_sink = broxy_cmd(tmp.path())
        .args([
            "contour",
            "serve",
            "--upstream",
            "http://127.0.0.1:8000",
            "--sink",
            "CANARY_SINK_BAD!",
        ])
        .output()?;
    assert_eq!(bad_sink.status.code(), Some(2));
    let sink_err = String::from_utf8_lossy(&bad_sink.stderr);
    assert!(
        sink_err.contains("invalid sink identifier") && !sink_err.contains("CANARY_SINK_BAD"),
        "contour --sink error leaked input: {sink_err}"
    );

    // 7. `broxy validate <unknown_format>` must not echo raw format name.
    let bad_fmt = broxy_cmd(tmp.path())
        .args(["validate", "CANARY_FMT_XYZ"])
        .output()?;
    assert_eq!(bad_fmt.status.code(), Some(2));
    let fmt_err = String::from_utf8_lossy(&bad_fmt.stderr);
    assert!(
        fmt_err.contains("unknown validation format") && !fmt_err.contains("CANARY_FMT_XYZ"),
        "validate format error leaked input: {fmt_err}"
    );

    // 8. Missing `--config` and `BROXY_POLICY_PATH` emit identical static errors with zero path echo.
    let miss_cfg_a = tmp.path().join("canary_missing_cfg_alpha.toml");
    let miss_cfg_b = tmp.path().join("canary_missing_cfg_beta.toml");
    let cfg_err_a = broxy_cmd(tmp.path())
        .args(["proxy", "--config"])
        .arg(&miss_cfg_a)
        .output()?;
    let cfg_err_b = broxy_cmd(tmp.path())
        .args(["proxy", "--config"])
        .arg(&miss_cfg_b)
        .output()?;
    assert_eq!(cfg_err_a.status.code(), Some(2));
    assert_eq!(cfg_err_b.status.code(), Some(2));
    assert_eq!(
        cfg_err_a.stderr, cfg_err_b.stderr,
        "missing --config stderr differed across paths"
    );
    let cfg_err_text = String::from_utf8_lossy(&cfg_err_a.stderr);
    assert!(
        cfg_err_text.contains("file not found")
            && !cfg_err_text.contains("canary_missing_cfg_alpha")
            && !cfg_err_text.contains(&tmp.path().display().to_string()),
        "missing --config error leaked path: {cfg_err_text}"
    );

    let miss_pol_a = tmp.path().join("canary_missing_pol_alpha.toml");
    let miss_pol_b = tmp.path().join("canary_missing_pol_beta.toml");
    let pol_err_a = broxy_cmd(tmp.path())
        .env("BROXY_POLICY_PATH", &miss_pol_a)
        .args(["proxy"])
        .output()?;
    let pol_err_b = broxy_cmd(tmp.path())
        .env("BROXY_POLICY_PATH", &miss_pol_b)
        .args(["proxy"])
        .output()?;
    assert_eq!(pol_err_a.status.code(), Some(2));
    assert_eq!(pol_err_b.status.code(), Some(2));
    assert_eq!(
        pol_err_a.stderr, pol_err_b.stderr,
        "missing BROXY_POLICY_PATH stderr differed across paths"
    );
    let pol_err_text = String::from_utf8_lossy(&pol_err_a.stderr);
    assert!(
        pol_err_text.contains("file not found")
            && !pol_err_text.contains("canary_missing_pol_alpha")
            && !pol_err_text.contains(&tmp.path().display().to_string()),
        "missing BROXY_POLICY_PATH error leaked path: {pol_err_text}"
    );
    Ok(())
}
