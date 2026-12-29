use super::*;

#[test]
fn malformed_json_multiline_and_overflow_salvage_safe_triage_once_only() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    let multiline_mixed = format!(
        "{FACT}INFO {TOK_KEY}={SECRET_TOKEN}\nINFO {{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"bad\": NaN\n}}\n"
    );
    let backtick_mixed = format!("{FACT}const tpl = `\n  {{\"{TOK_KEY}\": NaN}}\n  {MARKER}\n`;\n");
    let pure_doc = format!("{{\"{TOK_KEY}\": NaN, \"{SEC_KEY}\": \"{MARKER}\"}}\n");
    let overflow_multiline = format!(
        "{FACT}{}INFO {{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"bad\": NaN\n}}\n",
        "ordinary row\n".repeat(41_000)
    );
    let overflow_huge_mixed = format!(
        "{FACT}{}{{\"{TOK_KEY}\":\"{MARKER}\",\"pad\":\"{}\",\"tail\":NaN}}\n",
        "ordinary row\n".repeat(41_000),
        "a".repeat(2 * 1024 * 1024)
    );
    let pure_huge = format!(
        "{{\"{TOK_KEY}\":\"{MARKER}\",\"pad\":\"{}\",\"tail\":NaN}}\n",
        "a".repeat(2 * 1024 * 1024)
    );

    fs::write(root.join("multiline_mixed"), &multiline_mixed)?;
    fs::write(root.join("backtick_mixed"), &backtick_mixed)?;
    fs::write(root.join("pure_doc"), &pure_doc)?;
    fs::write(root.join("overflow_multiline"), &overflow_multiline)?;
    fs::write(root.join("overflow_huge_mixed"), &overflow_huge_mixed)?;
    fs::write(root.join("pure_huge"), &pure_huge)?;

    // 1) Short multi-line mixed & JS backtick: fail-closed (exit 2, empty stdout) + triage salvage
    // in BOTH manual and auto modes, plain and --triage, with single execution proof.
    for mode in ["manual", "auto"] {
        for triage in [false, true] {
            for (fixture, expect_salvage) in [
                ("multiline_mixed", true),
                ("backtick_mixed", true),
                ("pure_doc", false),
            ] {
                let marker_file = root.join(format!("once-{mode}-{triage}-{fixture}"));
                let script = format!("echo x >> '{}'; cat '{fixture}'", marker_file.display());
                let mut cmd = cli(&root, &home, &runtime, &state, true);
                cmd.env("BROXY_SESSION_MODE", mode).arg("run");
                if triage {
                    cmd.arg("--triage");
                }
                let out = cmd.args(["--shell", "--", &script]).output()?;
                assert_eq!(
                    out.status.code(),
                    Some(2),
                    "mode={mode} triage={triage} {fixture}"
                );
                assert!(out.stdout.is_empty(), "refusal stdout must be empty");
                assert_eq!(
                    fs::read_to_string(&marker_file)?,
                    "x\n",
                    "child ran more than once!"
                );

                let stderr = String::from_utf8(out.stderr)?;
                assert!(!stderr.contains(MARKER), "leaked MARKER: {stderr}");
                assert!(
                    !stderr.contains(SECRET_TOKEN),
                    "leaked SECRET_TOKEN: {stderr}"
                );
                assert!(
                    !stderr.contains("{{ref:log_"),
                    "refusal leaked log handle: {stderr}"
                );
                assert!(
                    stderr.contains("child=exit_zero(0)"),
                    "missing child axis: {stderr}"
                );
                assert!(
                    stderr.contains("protection=refused"),
                    "missing protection axis: {stderr}"
                );
                assert!(
                    stderr.contains("reason=malformed_json"),
                    "missing reason: {stderr}"
                );
                assert!(
                    stderr.contains("next=do_not_rerun_side_effects"),
                    "missing next: {stderr}"
                );

                let summary = extract_safe_summary(&stderr)?;
                if expect_salvage {
                    assert!(stderr.contains("output=partial_safe_summary"), "{stderr}");
                    assert!(stderr.contains("safe_summary=triage_prefix"), "{stderr}");
                    let doc = summary.ok_or("expected safe_summary triage JSON")?;
                    assert_eq!(doc["schema"], "broxy.triage.v2");
                    assert_eq!(doc["outcome"], "ok");
                    assert_eq!(doc["exit_code"], 0);
                    assert_eq!(doc["truncated"], true);
                    assert_eq!(doc["drill_needed"], true);
                    assert!(doc["log_ref"].is_null());
                    assert_eq!(doc["frames"][0]["code"], "E0308");
                    assert_eq!(doc["frames"][0]["file"], "src/lib.rs");
                    assert_eq!(doc["frames"][0]["line"], 42);
                } else {
                    assert!(stderr.contains("output=refused_none"), "{stderr}");
                    assert!(stderr.contains("safe_summary=none"), "{stderr}");
                    assert!(summary.is_none());
                }
            }
        }
    }

    // 2) Overflow (>512 KiB) mixed + multi-line broken JSON or 2 MiB JSON rescues E0308 in manual
    // mode, while pure 2 MiB JSON stays safe_summary=none.
    for (fixture, expected_reason, expect_salvage) in [
        ("overflow_multiline", "malformed_json", true),
        ("overflow_huge_mixed", "size_limit", true),
        ("pure_huge", "size_limit", false),
    ] {
        let marker_file = root.join(format!("once-over-{fixture}"));
        let script = format!("echo x >> '{}'; cat '{fixture}'", marker_file.display());
        let out = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "manual")
            .args(["run", "--shell", "--", &script])
            .output()?;
        assert_eq!(out.status.code(), Some(2), "{fixture}");
        assert!(out.stdout.is_empty());
        assert_eq!(fs::read_to_string(&marker_file)?, "x\n");
        let stderr = String::from_utf8(out.stderr)?;
        assert!(
            !stderr.contains(MARKER),
            "leaked marker in {fixture}: {stderr}"
        );
        assert!(
            stderr.contains(&format!("reason={expected_reason}")),
            "{stderr}"
        );
        let summary = extract_safe_summary(&stderr)?;
        if expect_salvage {
            let doc = summary.ok_or("expected overflow triage salvage")?;
            assert_eq!(doc["frames"][0]["code"], "E0308");
            assert_eq!(doc["truncated"], true);
        } else {
            assert!(stderr.contains("safe_summary=none"), "{stderr}");
            assert!(summary.is_none());
        }
    }
    Ok(())
}

#[test]
fn invalid_utf8_salvages_closed_prefixes_blocks_open_contexts_and_distinguishes_raw() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    // 1) Valid mixed diagnostic lines + secret BEFORE corrupt line (short + overflow, manual + auto).
    let mut short_bin =
        format!("{FACT}INFO {TOK_KEY}={SECRET_TOKEN}\npartial_{MARKER}_").into_bytes();
    short_bin.extend_from_slice(&[0xff, 0xfe, b'\n']);
    fs::write(root.join("short_bin"), &short_bin)?;

    let mut overflow_bin = format!(
        "{FACT}{}INFO {TOK_KEY}={SECRET_TOKEN}\npartial_{MARKER}_",
        "ordinary row\n".repeat(41_000)
    )
    .into_bytes();
    overflow_bin.push(0xff);
    fs::write(root.join("overflow_bin"), &overflow_bin)?;

    // Truncated multi-byte UTF-8 at EOF after valid diagnostic line.
    let mut trunc_utf8 = format!("{FACT}hello 猫\n").into_bytes();
    trunc_utf8.push(0xe7);
    fs::write(root.join("trunc_utf8"), &trunc_utf8)?;

    // Adversarial open JSON and open PEM spanning invalid UTF-8 -> MUST stay safe_summary=none!
    let mut open_json_bin =
        format!("{FACT}{{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"x\": \"").into_bytes();
    open_json_bin.extend_from_slice(&[0xff, b'"', b'}', b'\n']);
    fs::write(root.join("open_json_bin"), &open_json_bin)?;

    let dashes = "-".repeat(5);
    let mut open_pem_bin = format!("{FACT}{dashes}BEGIN PRIVATE KEY{dashes}\nMIIE\n").into_bytes();
    open_pem_bin.push(0xff);
    fs::write(root.join("open_pem_bin"), &open_pem_bin)?;

    for mode in ["manual", "auto"] {
        for (fixture, expect_salvage) in [
            ("short_bin", true),
            ("overflow_bin", true),
            ("trunc_utf8", true),
            ("open_json_bin", false),
            ("open_pem_bin", false),
        ] {
            let marker_file = root.join(format!("utf8-{mode}-{fixture}"));
            let script = format!("echo x >> '{}'; cat '{fixture}'", marker_file.display());
            let out = cli(&root, &home, &runtime, &state, true)
                .env("BROXY_SESSION_MODE", mode)
                .args(["run", "--shell", "--", &script])
                .output()?;
            assert_eq!(out.status.code(), Some(2), "mode={mode} {fixture}");
            assert!(out.stdout.is_empty(), "invalid UTF-8 stdout must be empty");
            assert_eq!(fs::read_to_string(&marker_file)?, "x\n");
            let stderr = String::from_utf8(out.stderr)?;
            assert!(!stderr.contains(MARKER), "leaked marker: {stderr}");
            assert!(!stderr.contains(SECRET_TOKEN), "leaked secret: {stderr}");
            assert!(!stderr.contains("{{ref:log_"), "leaked log ref: {stderr}");
            assert!(stderr.contains("child=exit_zero(0)"), "{stderr}");
            assert!(stderr.contains("stage=invalid_utf8"), "{stderr}");
            assert!(stderr.contains("reason=invalid_utf8"), "{stderr}");
            let summary = extract_safe_summary(&stderr)?;
            if expect_salvage {
                if fixture == "overflow_bin" {
                    assert!(stderr.contains("safe_summary=triage_fallback"), "{stderr}");
                    assert!(!stderr.contains("safe_prefix_lines="));
                } else {
                    assert!(
                        stderr.contains("safe_summary=triage_prefix"),
                        "mode={mode} {fixture}: {stderr}"
                    );
                }
                let doc = summary.ok_or("expected triage salvage")?;
                assert_eq!(doc["frames"][0]["code"], "E0308");
                assert_eq!(doc["truncated"], true);
                assert_eq!(doc["drill_needed"], true);
            } else {
                assert!(
                    stderr.contains("safe_summary=none"),
                    "mode={mode} {fixture}: {stderr}"
                );
                assert!(summary.is_none());
            }
        }
    }

    // 2) Child nonzero + child external signal + --raw mid-stream abort vs completed EOF child.
    let marker_nz = root.join("utf8-nonzero");
    let script_nz = format!("echo x >> '{}'; cat short_bin; exit 7", marker_nz.display());
    let nz = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &script_nz])
        .output()?;
    assert_eq!(nz.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&marker_nz)?, "x\n");
    let nz_err = String::from_utf8(nz.stderr)?;
    assert!(nz_err.contains("child=exit_nonzero(7)"), "{nz_err}");
    assert!(nz_err.contains("safe_summary=triage_prefix"), "{nz_err}");

    let raw_eof_marker = root.join("raw-eof-once");
    let raw_eof_script = format!(
        "echo x >> '{}'; printf 'ok\\n'; printf '{{\"token\":NaN}}' >&2",
        raw_eof_marker.display()
    );
    let raw_eof = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--raw", "--shell", "--", &raw_eof_script])
        .output()?;
    assert_eq!(raw_eof.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&raw_eof_marker)?, "x\n");
    let raw_eof_err = String::from_utf8(raw_eof.stderr)?;
    assert!(
        raw_eof_err.contains("child=exit_zero(0)"),
        "EOF child must not be marked aborted: {raw_eof_err}"
    );
    assert!(
        raw_eof_err.contains("reason=malformed_json"),
        "{raw_eof_err}"
    );
    assert!(raw_eof_err.contains("safe_summary=none"), "{raw_eof_err}");

    // The stop request and the observed signal are separate facts.
    let huge_stream = format!("{{\"msg\":\"{}\"}}", "a".repeat(2 * 1024 * 1024));
    fs::write(root.join("huge_raw"), &huge_stream)?;
    let raw_abort = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args([
            "run",
            "--raw",
            "--shell",
            "--",
            "cat huge_raw; exec sleep 5",
        ])
        .output()?;
    assert_eq!(raw_abort.status.code(), Some(2));
    let raw_abort_err = String::from_utf8(raw_abort.stderr)?;
    assert!(raw_abort_err.contains("child=signal(9)"), "{raw_abort_err}");
    assert!(
        raw_abort_err.contains("stop_requested=true"),
        "{raw_abort_err}"
    );
    assert!(
        raw_abort_err.contains("reason=size_limit"),
        "{raw_abort_err}"
    );
    assert!(
        raw_abort_err.contains("next=child_stop_requested"),
        "{raw_abort_err}"
    );
    Ok(())
}
