use super::*;

struct Gate2Dir(PathBuf);

impl Gate2Dir {
    fn create() -> io::Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        // Keep the Unix socket path short even under a long TMPDIR.
        for suffix in 0..1024 {
            let path = base.join(format!("b{pid:x}-{suffix:x}"));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }

    fn socket(&self) -> PathBuf {
        self.0.join("g")
    }
}

impl Drop for Gate2Dir {
    fn drop(&mut self) {
        let _socket = fs::remove_file(self.socket());
        let _dir = fs::remove_dir(&self.0);
    }
}

#[test]
fn ru_sse_live_saturated_queue_fails_closed_across_clean_alias_eof_and_invalid_utf8() -> TestResult
{
    let cases: [(&str, &[u8], &str); 7] = [
        (
            "clean",
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}\n\n",
            "hello",
        ),
        (
            "clean_tail",
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}",
            "hello",
        ),
        (
            "alias",
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"@O1\"}}]}\n\n",
            "@O1",
        ),
        (
            "alias_tail",
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"@O1\"}}]}",
            "@O1",
        ),
        (
            "invalid_utf8",
            b":bad \xff\xfe\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}\n\n",
            "hello",
        ),
        (
            "invalid_utf8_with_at",
            b":bad \xff\xfe\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello @O1\"}}]}\n\n",
            "hello",
        ),
        ("invalid_utf8_tail", b"data: \xff\xfehello @O1", "hello"),
    ];

    let dir = Gate2Dir::create()?;
    let sock = dir.socket();
    let gate2_listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;

    let (gate2_entered_tx, gate2_entered_rx) = mpsc::channel::<()>();
    let (gate2_release_tx, gate2_release_rx) = mpsc::channel::<()>();
    let gate2_srv = thread::spawn(move || -> Result<(), String> {
        let (mut s, _) = gate2_listener.accept().map_err(|e| e.to_string())?;
        let mut req_bytes = Vec::new();
        s.read_to_end(&mut req_bytes).map_err(|e| e.to_string())?;
        let _ = gate2_entered_tx.send(());
        let _ = gate2_release_rx.recv_timeout(Duration::from_secs(10));
        let req: serde_json::Value =
            serde_json::from_slice(&req_bytes).map_err(|e| e.to_string())?;
        let req_id = req["request_id"].as_str().unwrap_or_default();
        let reply = serde_json::json!({
            "protocol": "broxy.gate2.v1",
            "request_id": req_id,
            "verdict": "safe",
            "spans": []
        })
        .to_string();
        let _ = s.write_all(reply.as_bytes());
        drop(s);
        Ok(())
    });

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv_payloads: Vec<Vec<u8>> = (0..3)
        .flat_map(|_| cases.iter().map(|(_, body, _)| body.to_vec()))
        .collect();
    let srv = thread::spawn(move || -> Result<(), String> {
        for payload in srv_payloads {
            let (mut c, _) = upstream.accept().map_err(|e| e.to_string())?;
            let _ = read_http_request(&mut c).map_err(|e| e.to_string())?;
            c.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .map_err(|e| e.to_string())?;
            c.write_all(&payload).map_err(|e| e.to_string())?;
            c.flush().map_err(|e| e.to_string())?;
            drop(c);
        }
        Ok(())
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 4 * 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            wire_micro_tokens: WireMicroTokens::On,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::Gate2UnixSocket(sock),
                gate2_timeout_ms: 10_000,
                wire_micro_tokens: ContourToggle::On,
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        daemon.client(),
    )?;
    let ru_client = proxy.ru_guard_client().ok_or("missing ru_guard_client")?;
    let get_sse = request_wire("GET", "/v1/events", &[])?;

    // Phase 1 (`normal`): all 7 cases succeed and terminate cleanly with `0\r\n\r\n`.
    for (name, _, marker) in cases {
        let raw = send_raw_bytes(proxy.local_addr(), &get_sse)?;
        let decoded = decode_http_response_body(&raw)?;
        let body = String::from_utf8_lossy(&decoded);
        assert!(
            body.contains(marker),
            "normal/{name} missing expected marker `{marker}`: {body}"
        );
    }

    // Phase 2 (`full`): pause the LIVE RuGuardActor inside Gate-2 (strong_count > 0) and fill
    // all 64 bounded queue slots; 65th AuditJson gets immediate ServiceUnavailable and signals.
    let blocker_client = ru_client.clone();
    let blocker =
        thread::spawn(move || blocker_client.redact_outbound_text(b"hold live actor".to_vec()));
    gate2_entered_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|e| format!("live actor did not enter gate2: {e}"))?;

    let (sat_tx, sat_rx) = mpsc::channel::<()>();
    let mut fillers = Vec::with_capacity(65);
    for _ in 0..65 {
        let c = ru_client.clone();
        let tx = sat_tx.clone();
        fillers.push(thread::spawn(move || {
            let res = c.audit_report_json();
            if matches!(res, Err(ProxyError::ServiceUnavailable(_))) {
                let _ = tx.send(());
            }
            res
        }));
    }
    drop(sat_tx);
    sat_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|e| format!("live queue did not saturate: {e}"))?;

    // Confirm directly that the live actor rejects dispatch with ServiceUnavailable (not ActorClosed).
    assert!(matches!(
        ru_client.decode_inbound_text(Vec::new()),
        Err(ProxyError::ServiceUnavailable(_))
    ));
    assert!(matches!(
        ru_client.decode_inbound_text(b"@O1".to_vec()),
        Err(ProxyError::ServiceUnavailable(_))
    ));

    for (name, _, marker) in cases {
        let raw = send_raw_bytes(proxy.local_addr(), &get_sse)?;
        let wire = String::from_utf8_lossy(&raw);
        assert!(
            wire.starts_with("HTTP/1.1 200 OK"),
            "full/{name} bad head: {wire}"
        );
        assert!(
            !raw.ends_with(b"0\r\n\r\n") && decode_http_response_body(&raw).is_err(),
            "full/{name} must fail closed without terminal chunk: {wire}"
        );
        assert!(
            !wire.contains(marker),
            "full/{name} leaked `{marker}` past live saturated queue: {wire}"
        );
    }

    // Release Gate-2 and confirm the actor stayed live the whole time and drains cleanly.
    let _ = gate2_release_tx.send(());
    let blocked_res = blocker.join().map_err(|_| "blocker panicked")?;
    assert!(
        blocked_res.is_ok(),
        "live actor failed after gate2 release: {blocked_res:?}"
    );
    for h in fillers {
        let _ = h.join().map_err(|_| "filler panicked")?;
    }
    gate2_srv.join().map_err(|_| "gate2 panicked")??;

    // Phase 3 (`recovered`): all 7 cases succeed again on the exact same live actor.
    for (name, _, marker) in cases {
        let raw = send_raw_bytes(proxy.local_addr(), &get_sse)?;
        let decoded = decode_http_response_body(&raw)?;
        let body = String::from_utf8_lossy(&decoded);
        assert!(
            body.contains(marker),
            "recovered/{name} missing expected marker `{marker}`: {body}"
        );
    }

    proxy.shutdown();
    daemon.shutdown();
    srv.join().map_err(|_| "upstream panicked")??;
    Ok(())
}
