use super::*;

#[test]
fn item7_proxy_http_and_ipc_errors_are_static_without_echo_lengths_or_offsets() -> TestResult {
    // 1. Domain Display errors must never echo raw inputs or exact limits.
    let err_up =
        ProxyError::InvalidUpstream("https://user:CANARY_UP@evil.test/secret".into()).to_string();
    assert!(
        !err_up.contains("CANARY_UP") && !err_up.contains("evil.test"),
        "{err_up}"
    );

    let err_big = ProxyError::BodyTooLarge { limit: 777_123 }.to_string();
    assert!(
        !err_big.contains("777123") && !err_big.contains("777_123"),
        "{err_big}"
    );

    let err_status = HttpResponseHead::parse_head(b"HTTP/1.1 CANARY_STATUS OK\r\n\r\n")
        .expect_err("bad status")
        .to_string();
    assert!(!err_status.contains("CANARY_STATUS"), "{err_status}");

    let bad_req = HttpRequest {
        method: "POST".into(),
        path: "/".into(),
        version: "HTTP/1.1".into(),
        headers: vec![("Content-Length".into(), "CANARY_CL".into())],
        body: Vec::new(),
    };
    let err_cl = bad_req.content_length().expect_err("bad cl").to_string();
    assert!(!err_cl.contains("CANARY_CL"), "{err_cl}");

    let mut dec = ChunkedDecoder::new(1024);
    dec.push(b"CANARY_HEX\r\n")?;
    let err_hex = dec.next_step().expect_err("bad hex").to_string();
    assert!(!err_hex.contains("CANARY_HEX"), "{err_hex}");

    let denial = RuEgressPolicy::RuSovereign {
        allow_hosts: Vec::new(),
    }
    .check_egress_host("canary-host.example")
    .expect_err("denied")
    .to_string();
    assert!(
        denial.contains("ru-sovereign") && !denial.contains("canary-host.example"),
        "{denial}"
    );

    let mut aliaser = SessionTokenAliaser::with_capacity(1);
    let _ = aliaser.encode(concat!("{{ref:", "pii_01234567}}"))?;
    let err_cap = aliaser
        .encode(concat!("{{ref:", "pii_89abcdef}}"))
        .expect_err("capacity")
        .to_string();
    assert!(
        !err_cap.contains("limit=1") && !err_cap.contains('1'),
        "{err_cap}"
    );

    let err_sink = RuGuardActor::spawn(
        RuGuardConfig {
            authorized_sinks: vec!["CANARY SINK!".into()],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )
    .err()
    .ok_or("expected invalid sink")?
    .to_string();
    assert!(!err_sink.contains("CANARY"), "{err_sink}");

    // 2. Live HTTP proxy 413, 415, 403, 400 responses stay static.
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        broxy_ops::AntiSpinConfig::default(),
    )?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: "https://canary-egress.example".into(),
            max_body_bytes: 777,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuSovereign {
                allow_hosts: Vec::new(),
            },
            ..ProxyRuntimeOptions::default()
        },
        daemon.client(),
    )?;
    let send_raw = |raw: &[u8]| -> Result<String, Box<dyn Error>> {
        let mut s = TcpStream::connect(proxy.local_addr())?;
        // Proxy rejects oversized headers (400) or body (413) and closes early;
        // unread client bytes in the kernel buffer can trigger EPIPE/ECONNRESET on Linux.
        let _ = s.write_all(raw);
        let _ = s.flush();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(err)
                    if err.kind() == std::io::ErrorKind::ConnectionReset && !out.is_empty() =>
                {
                    break;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    };

    // 413: headers alone trigger Content-Length check; must not echo `777`.
    let resp_413 =
        send_raw(b"POST /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 900\r\n\r\n")?;
    assert!(
        resp_413.starts_with("HTTP/1.1 413") && !resp_413.contains("777"),
        "{resp_413}"
    );

    // 403: must keep `ru-sovereign` and must NOT echo `canary-egress.example`.
    let resp_403 = send_raw(b"GET /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
    assert!(
        resp_403.starts_with("HTTP/1.1 403")
            && resp_403.contains("ru-sovereign")
            && !resp_403.contains("canary-egress.example"),
        "{resp_403}"
    );

    // 400 oversized header: exact 64 KiB without terminator avoids unread-byte TCP RST,
    // and response must not echo `64 KiB` or header text.
    let hdr_prefix = "GET / HTTP/1.1\r\nX-Canary: ";
    let big_hdr = format!("{hdr_prefix}{}", "X".repeat(64 * 1024 - hdr_prefix.len()));
    let resp_400 = send_raw(big_hdr.as_bytes())?;
    assert!(
        resp_400.starts_with("HTTP/1.1 400")
            && !resp_400.contains("64 KiB")
            && !resp_400.contains("X-Canary"),
        "{resp_400}"
    );
    proxy.shutdown();

    // 415 compressed outbound body: must not echo Content-Encoding token.
    let proxy2 = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: "http://127.0.0.1:9".into(),
            max_body_bytes: 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        daemon.client(),
    )?;
    let mut s = TcpStream::connect(proxy2.local_addr())?;
    let _ = s.write_all(
        b"POST /v1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Encoding: canary_gzip_token\r\nContent-Length: 4\r\n\r\ntest",
    );
    let _ = s.flush();
    let mut resp_415 = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp_415.extend_from_slice(&buf[..n]),
            Err(err)
                if err.kind() == std::io::ErrorKind::ConnectionReset && !resp_415.is_empty() =>
            {
                break;
            }
            Err(err) => return Err(err.into()),
        }
    }
    let resp_415 = String::from_utf8_lossy(&resp_415);
    assert!(
        resp_415.starts_with("HTTP/1.1 415") && !resp_415.contains("canary_gzip_token"),
        "{resp_415}"
    );
    proxy2.shutdown();

    // 3. Live IPC server malformed JSON and LogZoom errors must not echo input or coordinates.
    let tmp = TestTempDir::new("ipc")?;
    let ipc_sock = tmp.path().join("ipc.sock");
    let ipc = IpcServer::bind(ipc_sock.clone(), daemon.client())?;
    let send_ipc = |payload: &str| -> Result<String, Box<dyn Error>> {
        let mut u = UnixStream::connect(&ipc_sock)?;
        u.write_all(payload.as_bytes())?;
        u.write_all(b"\n")?;
        u.flush()?;
        let mut reply = String::new();
        BufReader::new(u).read_line(&mut reply)?;
        Ok(reply)
    };
    let ipc_reply = send_ipc("{\"CANARY_IPC\": broken}")?;
    assert!(
        !ipc_reply.contains("CANARY_IPC")
            && !ipc_reply.contains("line")
            && !ipc_reply.contains("column"),
        "{ipc_reply}"
    );

    let ingest_reply: Value = serde_json::from_str(&send_ipc(
        &json!({"op": "log_ingest", "raw": "alpha\nbeta\ngamma\n"}).to_string(),
    )?)?;
    let log_handle = ingest_reply["handle"]
        .as_str()
        .ok_or("expected ingested log handle")?;

    // LogSlice invalid range via actor state (`state.rs:92`) must stay static without `777`/`333`.
    let actor_range = daemon.client().handle_ipc(IpcRequest::LogSlice {
        handle: log_handle.to_owned(),
        start: 777,
        end: 333,
    })?;
    match actor_range {
        IpcResponse::Error {
            message,
            code: Some(IpcErrorCode::InvalidRequest),
        } => {
            assert_eq!(message, "invalid 1-based line range");
            assert!(!message.contains("777") && !message.contains("333"));
        }
        other => return Err(format!("expected static InvalidRange error, got {other:?}").into()),
    }

    // Wire LogSlice invalid range also stays static without echoing `777`/`333`.
    let range_reply = send_ipc(
        &json!({"op": "log_slice", "handle": log_handle, "start": 777, "end": 333}).to_string(),
    )?;
    assert!(
        !range_reply.contains("777") && !range_reply.contains("333"),
        "wire LogSlice range error leaked coordinates: {range_reply}"
    );

    // LogGrep invalid regex must stay static without echoing pattern or regex coordinates.
    let grep_reply = send_ipc(
        &json!({"op": "log_grep", "handle": log_handle, "pattern": "[CANARY_REGEX_BAD", "max_matches": 5}).to_string(),
    )?;
    assert!(
        grep_reply.contains("invalid grep pattern")
            && !grep_reply.contains("CANARY_REGEX_BAD")
            && !grep_reply.contains("column")
            && !grep_reply.contains("line"),
        "LogGrep pattern error leaked input/coordinates: {grep_reply}"
    );

    // Missing log handle stays static without echoing handle ID.
    let missing_handle = concat!("{{ref:", "log_deadbeef}}");
    let missing_reply =
        send_ipc(&json!({"op": "log_triage", "handle": missing_handle}).to_string())?;
    assert!(
        missing_reply.contains("log reference not found") && !missing_reply.contains("deadbeef"),
        "LogTriage missing handle leaked id: {missing_reply}"
    );

    // IPC client connect errors on distinct missing socket paths produce identical static text (zero path echo).
    // Keep these paths shorter than the bound socket so both reach the missing-file check.
    let sock_a = tmp.path().join("a.sock");
    let sock_b = tmp.path().join("bb.sock");
    let conn_err_a = broxy_proxy::send_ipc_request(&sock_a, &IpcRequest::Stats)
        .expect_err("missing sock a")
        .to_string();
    let conn_err_b = broxy_proxy::send_ipc_request(&sock_b, &IpcRequest::Stats)
        .expect_err("missing sock b")
        .to_string();
    assert_eq!(conn_err_a, conn_err_b);
    assert_eq!(conn_err_a, "proxy I/O error: IPC socket not found");
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}
