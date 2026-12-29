use super::*;

#[test]
fn review_archive_grep_survives_real_ipc_limits() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let digest = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "yes row | head -n 150000"])
            .output()?,
    )?;
    let handle = extract_log_ref(&digest).ok_or("missing archive handle")?;
    let legacy = |max_matches| {
        broxy_proxy::send_ipc_request(
            &dir.join("live"),
            &broxy_proxy::IpcRequest::LogGrep {
                handle: handle.to_owned(),
                pattern: "row".into(),
                max_matches,
            },
        )
    };
    for count in [40_000, 100_000] {
        let reply = legacy(count)?;
        assert!(matches!(
            reply,
            broxy_proxy::IpcResponse::GrepHits { hits, notice: None } if hits.len() == count
        ));
    }
    assert!(matches!(
        legacy(150_000)?,
        broxy_proxy::IpcResponse::Error {
            code: Some(broxy_proxy::IpcErrorCode::SizeLimit),
            ..
        }
    ));
    for flags in [&[][..], &["--from", "1"][..]] {
        let result = cli(dir)
            .args([
                "log", "grep", "--socket", "live", "--raw", "--limit", "150000",
            ])
            .args(flags)
            .args([&handle, "row"])
            .output()?;
        let notice = String::from_utf8(result.stderr)?;
        assert!(result.status.success(), "{notice}");
        let count = result.stdout.len() / 4;
        assert!(count > 0 && count < 150000);
        assert_eq!(result.stdout, "row\n".repeat(count).as_bytes());
        let next = (count + 1).to_string();
        assert!(notice.contains(&format!("--from {next} ")), "{notice}");
        let tail = success(
            cli(dir)
                .args(["log", "grep", "--socket", "live", "--raw", "--from", &next])
                .args(["--limit", "1", &handle, "row"])
                .output()?,
        )?;
        assert_eq!(tail, "row\n");
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn compact_json_detector_agrees_with_serde_json() {
    let cases = [
        "{}",
        "[]",
        r#"{"k":[1,2,-3.5e-2,true,false,null,"a\"b\\c\/d\b\f\n\r\t\u0041\uD83D\uDE80"]}"#,
        r#"[{"nested":{"empty":{},"arr":[]}}]"#,
        r#"{"trailing":1,}"#,
        r#"[1,2,]"#,
        r#"{"bad_escape":"\q"}"#,
        r#"{"lone_high":"\uD800"}"#,
        r#"{"lone_low":"\uDC00"}"#,
        r#"{"bad_num":01}"#,
        r#"{"bad_frac":1.}"#,
        r#"{"bad_exp":1e+}"#,
        r#"{"ctrl":"a\u0000b"}"#,
        r#"{"raw_ctrl":"a"#,
        r#"{"two":1}{"objs":2}"#,
        r#"{"unclosed":[1,2}"#,
    ];
    for case in cases {
        let serde_container = serde_json::from_str::<serde_json::Value>(case)
            .is_ok_and(|v| v.is_object() || v.is_array());
        assert_eq!(
            is_compact_json_line(case),
            serde_container,
            "mismatch on {case:?}"
        );
    }
}

#[test]
fn raw_pipeline_separates_channels_and_keeps_large_records() -> Result {
    let tmp = support::runtime()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let json = format!("[\"{}\"]\n", "abc ".repeat(150_000));
    std::fs::write(dir.join("data"), &json)?;
    for socket in ["absent", "live"] {
        let out = cli(dir)
            .args([
                "run",
                "--socket",
                socket,
                "--raw",
                "--shell",
                "--",
                "printf warning >&2; cat data; exit 7",
            ])
            .output()?;
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(out.stderr, b"warning");
        assert_eq!(out.stdout.len(), json.len());
        assert!(out.stdout == json.as_bytes());
        let out = cli(dir)
            .args([
                "run", "--socket", socket, "--raw", "--stdin", "--", "cat", "-",
            ])
            .stdin(std::fs::File::open(dir.join("data"))?)
            .output()?;
        assert!(out.status.success() && out.stderr.is_empty());
        assert!(out.stdout == json.as_bytes());
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}
