use super::*;

#[test]
fn test2_live_gate2_ready_with_allowed_local_sovereign_upstream_and_masked_proxy_request()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let gate2 = MockGate2Server::spawn(sock.clone(), Gate2Mode::Safe)?;
    let upstream = MockHttpUpstream::spawn()?;

    let cfg_path = tmp.path().join("broxy.toml");
    let ca_dir = tmp.path().join("ca");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://{}\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            upstream.addr,
            ca_dir.display(),
            sock.display()
        ),
    )?;

    // Part A: `broxy doctor` MUST exit 0 and report BOTH gate2_socket READY and egress_route ALLOWED.
    let doc = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        doc.status.success(),
        "doctor must succeed when both gate2_socket and sovereign egress_route pass: stderr={}",
        String::from_utf8_lossy(&doc.stderr)
    );
    let stdout = String::from_utf8_lossy(&doc.stdout);
    assert!(
        stdout.contains(&format!(
            "Gate 2 local verifier: READY (broxy.gate2.v1 verified on {})",
            sock.display()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("Check gate2_socket: READY | protocol=broxy.gate2.v1"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign | upstreams=proxy.upstream=http://{} (explicit)",
            upstream.addr
        )),
        "{stdout}"
    );
    let hits_after_doctor = gate2.hits();
    assert!(
        hits_after_doctor >= 1,
        "expected live Gate 2 probe in doctor"
    );

    // Part B: synthetic request through real `broxy proxy` to local mock upstream succeeds with PII masked.
    let ipc_sock = tmp.path().join("proxy.ipc");
    let mut proxy = ProxyChild(
        broxy_cmd(tmp.path())
            .args(["proxy", "--listen", "127.0.0.1:0", "--config"])
            .arg(&cfg_path)
            .arg("--socket")
            .arg(&ipc_sock)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let proxy_stdout = proxy.0.stdout.take().ok_or("missing proxy stdout")?;
    let mut banner = String::new();
    BufReader::new(proxy_stdout).read_line(&mut banner)?;
    let listen_str = banner
        .split_whitespace()
        .find_map(|w| w.strip_prefix("listening="))
        .ok_or_else(|| format!("missing listening= banner: {banner}"))?;
    let proxy_addr: SocketAddr = listen_str.parse()?;

    let payload = r#"{"model":"local-sovereign","messages":[{"role":"user","content":"Клиент Иванов Иван Иванович, телефон +7 916 555-12-34, СНИЛС 112-233-445 95, ИНН 7707083893"}]}"#;
    let raw_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        upstream.addr,
        payload.len(),
        payload
    );
    let resp = send_http_request(proxy_addr, &raw_req)?;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 through sovereign proxy, got: {resp}"
    );

    let wire_seen = upstream.rx.recv_timeout(Duration::from_secs(3))?;
    assert!(
        !wire_seen.contains("Иванов")
            && !wire_seen.contains("916")
            && !wire_seen.contains("112-233-445")
            && !wire_seen.contains("7707083893"),
        "raw PII leaked to local upstream wire: {wire_seen}"
    );
    assert!(
        wire_seen.contains("@P") || wire_seen.contains("@O") || wire_seen.contains("{{ref:"),
        "expected masked wire micro-tokens/handles on upstream wire: {wire_seen}"
    );
    assert!(
        gate2.hits() > hits_after_doctor,
        "expected live Gate 2 check during proxy request (before={hits_after_doctor}, after={})",
        gate2.hits()
    );
    Ok(())
}

#[test]
fn test3_unreachable_and_bad_gate2_still_reports_allowed_sovereign_egress() -> TestResult {
    let tmp = tempfile::tempdir()?;

    // Case A: missing Gate 2 socket + allowed local sovereign upstream.
    let missing_sock = tmp.path().join("does-not-exist.sock");
    let cfg_missing = tmp.path().join("missing.toml");
    fs::write(
        &cfg_missing,
        format!(
            "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            missing_sock.display()
        ),
    )?;
    let out_missing = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_missing)
        .output()?;
    assert_eq!(out_missing.status.code(), Some(2));
    let stdout_missing = String::from_utf8_lossy(&out_missing.stdout);
    let stderr_missing = String::from_utf8_lossy(&out_missing.stderr);
    assert!(
        stdout_missing.contains("Check gate2_socket: UNREACHABLE | reason=socket_missing"),
        "{stdout_missing}"
    );
    assert!(
        stdout_missing.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign"
        ),
        "{stdout_missing}"
    );
    assert!(
        stderr_missing.contains("gate2_socket=UNREACHABLE")
            && stderr_missing.contains("egress_route=ALLOWED"),
        "{stderr_missing}"
    );

    // Case B: closed/stale 0600 socket file (nobody listening) + allowed local sovereign upstream.
    let closed_sock = tmp.path().join("closed.sock");
    {
        let stale_listener = UnixListener::bind(&closed_sock)?;
        fs::set_permissions(&closed_sock, fs::Permissions::from_mode(0o600))?;
        drop(stale_listener);
    }
    let cfg_closed = tmp.path().join("closed.toml");
    fs::write(
        &cfg_closed,
        format!(
            "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            closed_sock.display()
        ),
    )?;
    let out_closed = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_closed)
        .output()?;
    assert_eq!(out_closed.status.code(), Some(2));
    let stdout_closed = String::from_utf8_lossy(&out_closed.stdout);
    assert!(
        stdout_closed.contains("Check gate2_socket: UNREACHABLE | reason=connect_failed"),
        "{stdout_closed}"
    );
    assert!(
        stdout_closed.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign"
        ),
        "{stdout_closed}"
    );

    // Case C: protocol mismatch on live 0600 socket + allowed local sovereign upstream.
    let bad_proto_sock = tmp.path().join("bad-proto.sock");
    let _bad_proto = MockGate2Server::spawn(bad_proto_sock.clone(), Gate2Mode::ProtocolMismatch)?;
    let cfg_proto = tmp.path().join("proto.toml");
    fs::write(
        &cfg_proto,
        format!(
            "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            bad_proto_sock.display()
        ),
    )?;
    let out_proto = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_proto)
        .output()?;
    assert_eq!(out_proto.status.code(), Some(2));
    let stdout_proto = String::from_utf8_lossy(&out_proto.stdout);
    assert!(
        stdout_proto.contains("Check gate2_socket: PROTOCOL_MISMATCH | protocol=broxy.gate2.v1"),
        "{stdout_proto}"
    );
    assert!(
        stdout_proto.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign"
        ),
        "{stdout_proto}"
    );

    // Case D: BOTH fail (0644 unsafe socket + implicit default openai under ru_sovereign) -> BOTH reported!
    fs::set_permissions(&closed_sock, fs::Permissions::from_mode(0o644))?;
    let cfg_both = tmp.path().join("both.toml");
    fs::write(
        &cfg_both,
        format!(
            "profile = \"strict\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            closed_sock.display()
        ),
    )?;
    let out_both = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_both)
        .output()?;
    assert_eq!(out_both.status.code(), Some(2));
    let stdout_both = String::from_utf8_lossy(&out_both.stdout);
    let stderr_both = String::from_utf8_lossy(&out_both.stderr);
    assert!(
        stdout_both.contains("Check gate2_socket: UNSAFE_PERMISSIONS"),
        "{stdout_both}"
    );
    assert!(
        stdout_both.contains("Check egress_route (Egress policy & upstream route): REFUSED"),
        "{stdout_both}"
    );
    assert!(
        stderr_both.contains("gate2_socket=UNSAFE_PERMISSIONS")
            && stderr_both.contains("egress_route=REFUSED"),
        "{stderr_both}"
    );
    Ok(())
}
