use super::*;

#[test]
fn test6_zero_trace_sanitizes_credentials_paths_and_queries_with_runtime_parity() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let _gate2 = MockGate2Server::spawn(sock.clone(), Gate2Mode::Safe)?;

    let secret_url = |scheme: &str, host_port: &str| -> String {
        let user = "user";
        let pw = concat!("top", "secret");
        let qname = concat!("api_", "key");
        let qval = concat!("tok", "123");
        format!("{scheme}://{user}:{pw}@{host_port}/v1?{qname}={qval}")
    };
    let query_path = || -> String {
        let qname = concat!("api_", "key");
        let qval = concat!("tok", "123");
        format!("/v1?{qname}={qval}")
    };

    let assert_zero_leak = |stdout: &str, stderr: &str| {
        for forbidden in [
            "user:",
            "topsecret",
            "tok123",
            "api_key",
            "/v1",
            "example=1",
        ] {
            assert!(
                !stdout.contains(forbidden) && !stderr.contains(forbidden),
                "sensitive URL component `{forbidden}` leaked! stdout={stdout} | stderr={stderr}"
            );
        }
    };

    // Case A: ALLOWED sovereign local upstream with path + query token (runtime-valid host `127.0.0.1`).
    let cfg_allow = tmp.path().join("allow-path-query.toml");
    let allow_url = format!("http://127.0.0.1:8000{}", query_path());
    fs::write(
        &cfg_allow,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"{allow_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_allow = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_allow)
        .output()?;
    let stdout_allow = String::from_utf8_lossy(&out_allow.stdout);
    let stderr_allow = String::from_utf8_lossy(&out_allow.stderr);
    assert!(
        out_allow.status.success(),
        "valid local upstream with path/query should be ALLOWED: stderr={stderr_allow}"
    );
    assert!(
        stdout_allow.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign | upstreams=proxy.upstream=http://127.0.0.1:8000 (explicit)"
        ),
        "{stdout_allow}"
    );
    assert_zero_leak(&stdout_allow, &stderr_allow);

    // Case B: Runtime parity — local upstream with userinfo + path + query is REFUSED
    // because runtime `ParsedUpstream::parse` keeps userinfo in `host`, and ZERO secrets leak!
    let cfg_userinfo_local = tmp.path().join("refuse-userinfo-local.toml");
    let userinfo_local_url = secret_url("http", "127.0.0.1:8000");
    fs::write(
        &cfg_userinfo_local,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"{userinfo_local_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_userinfo_local = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_userinfo_local)
        .output()?;
    let stdout_userinfo_local = String::from_utf8_lossy(&out_userinfo_local.stdout);
    let stderr_userinfo_local = String::from_utf8_lossy(&out_userinfo_local.stderr);
    assert_eq!(out_userinfo_local.status.code(), Some(2));
    assert!(
        stderr_userinfo_local.contains("<invalid-url>"),
        "expected sanitized invalid-url error for userinfo URL: {stderr_userinfo_local}"
    );
    assert_zero_leak(&stdout_userinfo_local, &stderr_userinfo_local);

    // Case C: Runtime parity — `http://localhost?example=1` parses host `localhost` (ALLOWED)
    // and `example=1` never leaks to stdout or stderr.
    let cfg_query_auth = tmp.path().join("allow-query-authority.toml");
    fs::write(
        &cfg_query_auth,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://localhost?example=1\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_query_auth = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_query_auth)
        .output()?;
    let stdout_query_auth = String::from_utf8_lossy(&out_query_auth.stdout);
    let stderr_query_auth = String::from_utf8_lossy(&out_query_auth.stderr);
    assert_eq!(out_query_auth.status.code(), Some(0));
    assert!(
        stdout_query_auth.contains("Check egress_route (Egress policy & upstream route): ALLOWED")
            && stdout_query_auth.contains("proxy.upstream=http://localhost (explicit)"),
        "{stdout_query_auth}"
    );
    assert_zero_leak(&stdout_query_auth, &stderr_query_auth);

    // Case C2: Spoofed `.sbercloud.ru` in query or fragment MUST be REFUSED.
    for (idx, spoof_url) in [
        "https://evil.com?foo=.sbercloud.ru",
        "https://evil.com#.sbercloud.ru",
    ]
    .iter()
    .enumerate()
    {
        let cfg_spoof = tmp.path().join(format!("refuse-spoof-{idx}.toml"));
        fs::write(
            &cfg_spoof,
            format!(
                "profile = \"strict\"\n\
                 [proxy]\n\
                 upstream = \"{spoof_url}\"\n\
                 [compliance.ru_152fz]\n\
                 enabled = true\n\
                 egress = \"ru_sovereign\"\n\
                 gate2_socket = \"{}\"\n",
                sock.display()
            ),
        )?;
        let out_spoof = broxy_cmd(tmp.path())
            .args(["doctor", "--config"])
            .arg(&cfg_spoof)
            .output()?;
        let stdout_spoof = String::from_utf8_lossy(&out_spoof.stdout);
        let stderr_spoof = String::from_utf8_lossy(&out_spoof.stderr);
        assert_eq!(out_spoof.status.code(), Some(2));
        assert!(
            stdout_spoof.contains("Check egress_route (Egress policy & upstream route): REFUSED")
                && stdout_spoof.contains("proxy.upstream=https://evil.com (explicit)")
                && !stdout_spoof.contains("sbercloud")
                && !stderr_spoof.contains("sbercloud"),
            "spoof `{spoof_url}` leaked or allowed: stdout={stdout_spoof} stderr={stderr_spoof}"
        );
    }

    // Case D: REFUSED foreign upstream with explicit port, userinfo, path, and query token
    // (rejected at config parse with static sanitized `<invalid-url>` and zero secret echo).
    let cfg_refuse_port = tmp.path().join("refuse-secret-url-port.toml");
    let refuse_port_url = secret_url("https", "api.openai.com:443");
    fs::write(
        &cfg_refuse_port,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"{refuse_port_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_refuse_port = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_refuse_port)
        .output()?;
    let stdout_refuse_port = String::from_utf8_lossy(&out_refuse_port.stdout);
    let stderr_refuse_port = String::from_utf8_lossy(&out_refuse_port.stderr);
    assert_eq!(out_refuse_port.status.code(), Some(2));
    assert!(
        stderr_refuse_port.contains("<invalid-url>"),
        "expected sanitized invalid-url error: {stderr_refuse_port}"
    );
    assert_zero_leak(&stdout_refuse_port, &stderr_refuse_port);

    // Case E: REFUSED foreign upstream without explicit port (rejected at config parse) —
    // MUST exit non-zero with static message and zero raw URL echo.
    let cfg_refuse_raw = tmp.path().join("refuse-secret-url-raw.toml");
    let refuse_raw_url = secret_url("https", "api.openai.com");
    fs::write(
        &cfg_refuse_raw,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"{refuse_raw_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_refuse_raw = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_refuse_raw)
        .output()?;
    let stdout_refuse_raw = String::from_utf8_lossy(&out_refuse_raw.stdout);
    let stderr_refuse_raw = String::from_utf8_lossy(&out_refuse_raw.stderr);
    assert_eq!(out_refuse_raw.status.code(), Some(2));
    assert!(
        stderr_refuse_raw.contains("<invalid-url>"),
        "expected sanitized placeholder in stderr: {stderr_refuse_raw}"
    );
    assert_zero_leak(&stdout_refuse_raw, &stderr_refuse_raw);

    // Case F: REFUSED route URL with userinfo + query + path (rejected at config parse, zero leak).
    let cfg_route = tmp.path().join("refuse-route-secret-url.toml");
    let refuse_route_url = secret_url("https", "api.anthropic.com:443");
    fs::write(
        &cfg_route,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [[proxy.routes]]\n\
             prefix = \"/cloud\"\n\
             upstream = \"{refuse_route_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_route = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_route)
        .output()?;
    let stdout_route = String::from_utf8_lossy(&out_route.stdout);
    let stderr_route = String::from_utf8_lossy(&out_route.stderr);
    assert_eq!(out_route.status.code(), Some(2));
    assert!(
        stderr_route.contains("invalid broxy.toml:"),
        "expected sanitized config parse error for userinfo route: {stderr_route}"
    );
    assert_zero_leak(&stdout_route, &stderr_route);
    Ok(())
}

#[test]
fn test8_unterminated_toml_string_never_leaks_credentials_path_or_query() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let bad_toml = tmp.path().join("unterminated.toml");
    let user = "user";
    let pw = concat!("secret", "99");
    let qname = "tok";
    let qval = concat!("canary", "88");
    // Deliberately omit the closing quote so TOML parsing fails with a syntax error excerpt.
    fs::write(
        &bad_toml,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"https://{user}:{pw}@api.openai.com/v1?{qname}={qval}\n"
        ),
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&bad_toml)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("TOML syntax or schema error"),
        "expected fixed TOML error message in stderr: {stderr}"
    );
    for forbidden in [pw, "/v1", qval, "api.openai.com", "user:"] {
        assert!(
            !stdout.contains(forbidden) && !stderr.contains(forbidden),
            "unterminated TOML leaked `{forbidden}`! stdout={stdout} | stderr={stderr}"
        );
    }
    Ok(())
}
