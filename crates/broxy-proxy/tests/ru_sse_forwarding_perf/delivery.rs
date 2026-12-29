use super::*;

#[test]
fn ru_sse_flushes_first_event_immediately_without_buffering_across_reads() -> TestResult {
    let seed_req = r#"{"model":"gpt-5","messages":[{"role":"user","content":"ИНН 7707083893"}]}"#;
    let ping_req = r#"{"model":"gpt-5","messages":[{"role":"user","content":"status 60.01"}]}"#;

    let (release_tx_1, release_rx_1) = mpsc::channel::<()>();
    let (release_tx_2, release_rx_2) = mpsc::channel::<()>();

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || -> Result<(), String> {
        let (mut c, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut c).map_err(|e| e.to_string())?;
        let ok = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}",
            ok.len()
        );
        c.write_all(reply.as_bytes()).map_err(|e| e.to_string())?;
        drop(c);

        // Stream 1: first event with @O1, then hold socket open until client confirms receipt.
        let (mut c1, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut c1).map_err(|e| e.to_string())?;
        c1.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .map_err(|e| e.to_string())?;
        c1.write_all(
            b"data: {\"id\":\"t1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"live @O1\"}}]}\n\n",
        )
        .map_err(|e| e.to_string())?;
        c1.flush().map_err(|e| e.to_string())?;
        let _ = release_rx_1.recv_timeout(Duration::from_secs(5));
        c1.write_all(b"data: [DONE]\n\n")
            .map_err(|e| e.to_string())?;
        c1.flush().map_err(|e| e.to_string())?;
        drop(c1);

        // Stream 2: a clean event must also flush immediately.
        let (mut c2, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut c2).map_err(|e| e.to_string())?;
        c2.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .map_err(|e| e.to_string())?;
        c2.write_all(
            b"data: {\"id\":\"t2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"instant plain\"}}]}\n\n",
        )
        .map_err(|e| e.to_string())?;
        c2.flush().map_err(|e| e.to_string())?;
        let _ = release_rx_2.recv_timeout(Duration::from_secs(5));
        c2.write_all(b"data: [DONE]\n\n")
            .map_err(|e| e.to_string())?;
        c2.flush().map_err(|e| e.to_string())?;
        drop(c2);
        Ok(())
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = start_ru_proxy(upstream_addr, &daemon)?;

    let seed_resp = send_raw_bytes(proxy.local_addr(), &post_json_request(seed_req)?)?;
    assert!(String::from_utf8_lossy(&seed_resp).starts_with("HTTP/1.1 200 OK"));

    // Verify immediate delivery of Event 1 (@O1) while upstream stays open.
    let mut s1 = TcpStream::connect(proxy.local_addr())?;
    s1.set_read_timeout(Some(Duration::from_secs(2)))?;
    s1.write_all(&post_json_request(ping_req)?)?;
    s1.flush()?;
    let mut acc1 = Vec::new();
    let mut tmp = [0u8; 4096];
    while !String::from_utf8_lossy(&acc1).contains("{{ref:org_") {
        let n = s1.read(&mut tmp)?;
        assert!(n > 0, "stream closed before first @O1 event arrived");
        acc1.extend_from_slice(&tmp[..n]);
    }
    let _ = release_tx_1.send(());
    let _ = s1.read_to_end(&mut acc1)?;
    assert!(String::from_utf8_lossy(&acc1).contains("[DONE]"));

    // Verify immediate delivery of Event 1 (no @) while upstream stays open.
    let mut s2 = TcpStream::connect(proxy.local_addr())?;
    s2.set_read_timeout(Some(Duration::from_secs(2)))?;
    s2.write_all(&post_json_request(ping_req)?)?;
    s2.flush()?;
    let mut acc2 = Vec::new();
    while !String::from_utf8_lossy(&acc2).contains("instant plain") {
        let n = s2.read(&mut tmp)?;
        assert!(n > 0, "stream closed before first clean event arrived");
        acc2.extend_from_slice(&tmp[..n]);
    }
    let _ = release_tx_2.send(());
    let _ = s2.read_to_end(&mut acc2)?;
    assert!(String::from_utf8_lossy(&acc2).contains("[DONE]"));

    proxy.shutdown();
    daemon.shutdown();
    srv.join().map_err(|_| "upstream panicked")??;
    Ok(())
}

#[test]
fn ru_sse_mid_stream_burn_fails_closed_for_subsequent_aliases_and_handles() -> TestResult {
    let clean_sha256 = broxy_ops::domain::compare::sha256_hex(b"synthetic event stream");
    let seed_req = format!(
        r#"{{"model":"gpt-5","messages":[{{"role":"user","content":"ИНН 7707083893 {clean_sha256}"}}]}}"#
    );
    let ping_req = r#"{"model":"gpt-5","messages":[{"role":"user","content":"status 60.01"}]}"#;
    let (burned_tx, burned_rx) = mpsc::channel::<()>();

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || -> Result<(), String> {
        let (mut c, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut c).map_err(|e| e.to_string())?;
        let ok = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}",
            ok.len()
        );
        c.write_all(reply.as_bytes()).map_err(|e| e.to_string())?;
        drop(c);

        let (mut sse, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut sse).map_err(|e| e.to_string())?;
        sse.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .map_err(|e| e.to_string())?;
        sse.write_all(
            b"data: {\"id\":\"b1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"PRE @O1 @H1\"}}]}\n\n",
        )
        .map_err(|e| e.to_string())?;
        sse.flush().map_err(|e| e.to_string())?;

        burned_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|e| e.to_string())?;

        sse.write_all(
            b"data: {\"id\":\"b1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"POST @O1 @H1\"}}]}\n\ndata: [DONE]\n\n",
        )
        .map_err(|e| e.to_string())?;
        sse.flush().map_err(|e| e.to_string())?;
        Ok(())
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = start_ru_proxy(upstream_addr, &daemon)?;

    let seed_resp = send_raw_bytes(proxy.local_addr(), &post_json_request(&seed_req)?)?;
    assert!(String::from_utf8_lossy(&seed_resp).starts_with("HTTP/1.1 200 OK"));

    let mut client = TcpStream::connect(proxy.local_addr())?;
    client.set_read_timeout(Some(Duration::from_secs(3)))?;
    client.write_all(&post_json_request(ping_req)?)?;
    client.flush()?;

    // Read until Event 1 (pre-burn) has arrived and expanded @O1 and rehydrated @H1.
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    while !String::from_utf8_lossy(&raw).contains(&clean_sha256) {
        let n = client.read(&mut tmp)?;
        assert!(n > 0, "stream closed before pre-burn event arrived");
        raw.extend_from_slice(&tmp[..n]);
    }
    assert!(String::from_utf8_lossy(&raw).contains("{{ref:org_"));

    // Atomically burn Vault + RuGuardActor + alias ledger mid-stream!
    let burn_reply = daemon.client().handle_ipc(IpcRequest::Burn)?;
    assert!(matches!(burn_reply, IpcResponse::Burned { .. }));
    let _ = burned_tx.send(());

    let _ = client.read_to_end(&mut raw)?;
    let body = String::from_utf8(decode_http_response_body(&raw)?)?;
    let post_idx = body.find("POST ").ok_or("missing post-burn event")?;
    let post_segment = &body[post_idx..];
    assert!(
        post_segment.contains("POST @O1 @H1"),
        "post-burn aliases must stay unexpanded fail-closed, got: {post_segment}"
    );
    assert!(
        !post_segment.contains("{{ref:org_") && !post_segment.contains(&clean_sha256),
        "post-burn stream leaked pre-burn alias or rehydrated hash: {post_segment}"
    );

    proxy.shutdown();
    daemon.shutdown();
    srv.join().map_err(|_| "upstream panicked")??;
    Ok(())
}
