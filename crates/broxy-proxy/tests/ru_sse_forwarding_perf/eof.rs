use super::*;

#[test]
fn ru_sse_mid_line_eof_premature_close_and_connection_state_reset() -> TestResult {
    let clean_sha256 = broxy_ops::domain::compare::sha256_hex(b"synthetic event stream");
    let seed_req = format!(
        r#"{{"model":"gpt-5","messages":[{{"role":"user","content":"ИНН 7707083893 {clean_sha256}"}}]}}"#
    );
    let ping_req = r#"{"model":"gpt-5","messages":[{"role":"user","content":"status 60.01"}]}"#;

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || -> Result<(), String> {
        // 1. Seed @O1 and @H1.
        let (mut c, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut c).map_err(|e| e.to_string())?;
        let ok = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}",
            ok.len()
        );
        c.write_all(reply.as_bytes()).map_err(|e| e.to_string())?;
        drop(c);

        // 2. UntilEof closing mid-line without trailing `\n`: trailing line must still decode & flush.
        let (mut c_eof, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut c_eof).map_err(|e| e.to_string())?;
        c_eof
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .map_err(|e| e.to_string())?;
        c_eof
            .write_all(
                b"data: {\"id\":\"e1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"first @O1\"}}]}\n\ndata: {\"id\":\"e2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"tail-no-nl @H1\"}}]}",
            )
            .map_err(|e| e.to_string())?;
        c_eof.flush().map_err(|e| e.to_string())?;
        drop(c_eof);

        // 3. Chunked stream truncated mid-line before terminal `0\r\n\r\n`: must abort cleanly without hanging.
        let (mut c_cut, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut c_cut).map_err(|e| e.to_string())?;
        let partial =
            b"data: {\"id\":\"cut\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"half @O";
        let cut_wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
            partial.len()
        );
        c_cut
            .write_all(cut_wire.as_bytes())
            .map_err(|e| e.to_string())?;
        c_cut.write_all(partial).map_err(|e| e.to_string())?;
        c_cut.write_all(b"\r\n").map_err(|e| e.to_string())?;
        c_cut.flush().map_err(|e| e.to_string())?;
        drop(c_cut);

        // 4. Fresh connection on the same proxy: buffers/state must be completely reset.
        let (mut c_fresh, _) = upstream.accept().map_err(|e| e.to_string())?;
        let _ = read_http_request(&mut c_fresh).map_err(|e| e.to_string())?;
        c_fresh
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .map_err(|e| e.to_string())?;
        c_fresh
            .write_all(
                b"data: {\"id\":\"fresh\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"clean @O1 @H1\"}}]}\n\ndata: [DONE]\n\n",
            )
            .map_err(|e| e.to_string())?;
        c_fresh.flush().map_err(|e| e.to_string())?;
        drop(c_fresh);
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

    // Mid-line EOF without trailing `\n` delivers both Event 1 and decoded Event 2 cleanly.
    let eof_raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req)?)?;
    let eof_body = String::from_utf8(decode_http_response_body(&eof_raw)?)?;
    assert!(
        eof_body.contains("first ") && eof_body.contains("{{ref:org_"),
        "missing first event before mid-line EOF: {eof_body}"
    );
    assert!(
        eof_body.contains("tail-no-nl ") && eof_body.contains(&clean_sha256),
        "trailing incomplete SSE line was lost or not decoded on EOF: {eof_body}"
    );

    // Premature chunked close mid-line aborts without emitting terminal `0\r\n\r\n`.
    let cut_raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req)?)?;
    let cut_wire = String::from_utf8_lossy(&cut_raw);
    assert!(cut_wire.starts_with("HTTP/1.1 200 OK"), "{cut_wire}");
    assert!(
        decode_http_response_body(&cut_raw).is_err(),
        "truncated chunked SSE stream must not emit a valid terminal chunk: {cut_wire}"
    );
    assert!(
        !cut_wire.contains("\"cut\""),
        "incomplete SSE line must not be emitted on premature disconnect: {cut_wire}"
    );

    // Subsequent SSE connection starts with clean state (no leftover bytes from prior disconnect).
    let fresh_raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req)?)?;
    let fresh_body = String::from_utf8(decode_http_response_body(&fresh_raw)?)?;
    assert!(
        fresh_body.contains("clean ")
            && fresh_body.contains("{{ref:org_")
            && fresh_body.contains(&clean_sha256)
            && fresh_body.contains("data: [DONE]"),
        "fresh connection after disconnect failed: {fresh_body}"
    );
    assert!(
        !fresh_body.contains("\"cut\"") && !fresh_body.contains("tail-no-nl"),
        "stale state leaked across connections: {fresh_body}"
    );

    proxy.shutdown();
    daemon.shutdown();
    srv.join().map_err(|_| "upstream panicked")??;
    Ok(())
}
