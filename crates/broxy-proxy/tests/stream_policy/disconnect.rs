use super::*;

#[test]
fn live_proxy_mid_stream_client_drop_releases_worker_and_shuts_down_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let daemon = broxy_proxy::SessionDaemon::spawn(
        broxy_vault::VaultConfig::default(),
        ScanPolicy::default(),
        broxy_ops::AntiSpinConfig::default(),
    )?;
    let session = daemon.client();
    let clean_raw = "12".repeat(32);
    let clean_handle = session.vault_put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes())?;
    let clean_ref = clean_handle.as_str().to_owned();

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let (disconnect_tx, disconnect_rx) = mpsc::channel::<bool>();

    let srv = std::thread::spawn(move || -> std::io::Result<()> {
        let mut workers = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = upstream.accept()?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            sock.set_write_timeout(Some(Duration::from_secs(5)))?;
            let req = drain_http_request(&mut sock)?;
            if req.starts_with("GET /v1/drop-me ") {
                let tx = disconnect_tx.clone();
                workers.push(std::thread::spawn(move || {
                    let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    if sock.write_all(head).is_err() {
                        let _ = tx.send(true);
                        return;
                    }
                    let first = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"first-visible-event\"},\"finish_reason\":null}]}\n\n";
                    if sock.write_all(&http_chunk(first)).is_err() || sock.flush().is_err() {
                        let _ = tx.send(true);
                        return;
                    }
                    let filler = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"keep-streaming\"},\"finish_reason\":null}]}\n\n";
                    let chunk = http_chunk(filler);
                    let mut disconnected = false;
                    for _ in 0..200 {
                        std::thread::sleep(Duration::from_millis(5));
                        if sock.write_all(&chunk).is_err() || sock.flush().is_err() {
                            disconnected = true;
                            break;
                        }
                    }
                    let _ = tx.send(disconnected);
                }));
            } else {
                let body = format!(
                    "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"ok={clean_ref}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
                );
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )?;
                sock.write_all(&http_chunk(body.as_bytes()))?;
                sock.write_all(b"0\r\n\r\n")?;
                sock.flush()?;
            }
        }
        for w in workers {
            let _ = w.join();
        }
        Ok(())
    });

    let proxy = broxy_proxy::ProxyServer::bind(
        broxy_proxy::ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            ..broxy_proxy::ProxyConfig::default()
        },
        session,
    )?;

    // 1. Client connects, receives the first SSE frame, and abruptly drops the connection.
    {
        let mut c1 = send_sse_get(proxy.local_addr(), "/v1/drop-me")?;
        let mut r1 = ChunkedSseReader::new();
        r1.read_until(&mut c1, &[7, 5, 3], Duration::ZERO, |decoded| {
            decoded.contains("first-visible-event")
        })?;
        assert!(r1.decoded.contains("first-visible-event"));
        drop(c1);
    }

    // 2. Proxy immediately serves a subsequent healthy SSE request without blocking.
    let mut c2 = send_sse_get(proxy.local_addr(), "/v1/after-drop")?;
    let mut r2 = ChunkedSseReader::new();
    r2.read_until(&mut c2, &[7, 7, 7], Duration::ZERO, |_| false)?;
    assert!(
        r2.complete,
        "post-drop healthy request did not finish cleanly"
    );
    assert!(r2.decoded.contains(&clean_raw));
    assert!(r2.decoded.contains("data: [DONE]"));

    // 3. Proxy closed the orphaned upstream socket and shuts down quickly without hanging.
    let noticed_disconnect = disconnect_rx.recv_timeout(Duration::from_secs(3))?;
    assert!(
        noticed_disconnect,
        "proxy did not close upstream stream after mid-stream client disconnect"
    );

    let shutdown_start = Instant::now();
    proxy.shutdown();
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(5),
        "proxy.shutdown() stalled after mid-stream client drop: {:?}",
        shutdown_start.elapsed()
    );

    srv.join()
        .map_err(|_| "client-drop mock upstream panicked")??;
    daemon.shutdown();
    Ok(())
}

#[test]
fn live_proxy_truncated_upstream_sse_fails_closed_without_leaking_partial_ref_and_recovers()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    let daemon = broxy_proxy::SessionDaemon::spawn(
        broxy_vault::VaultConfig::default(),
        ScanPolicy::default(),
        broxy_ops::AntiSpinConfig::default(),
    )?;
    let session = daemon.client();
    let clean_raw = "34".repeat(32);
    let clean_handle = session.vault_put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes())?;
    let clean_ref = clean_handle.as_str().to_owned();
    let partial_ref = clean_ref.get(..12).ok_or("short clean handle")?.to_owned();
    let partial_for_srv = partial_ref.clone();
    let clean_ref_for_srv = clean_ref.clone();

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;

    let srv = std::thread::spawn(move || -> std::io::Result<()> {
        for _ in 0..4 {
            let (mut sock, _) = upstream.accept()?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            sock.set_write_timeout(Some(Duration::from_secs(5)))?;
            let req = drain_http_request(&mut sock)?;
            if req.starts_with("GET /v1/trunc-chunked ") {
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )?;
                let c1 = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"safe-1\"},\"finish_reason\":null}]}\n\n";
                let c2 = format!(
                    "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"prefix-before-ref {partial_for_srv}\"}},\"finish_reason\":null}}]}}\n\n"
                );
                let c3 = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"cut-mid-json";
                sock.write_all(&http_chunk(c1))?;
                sock.write_all(&http_chunk(c2.as_bytes()))?;
                sock.write_all(&http_chunk(c3))?;
                sock.flush()?;
            } else if req.starts_with("GET /v1/trunc-eof ") {
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )?;
                let first = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"safe-2\"},\"finish_reason\":null}]}\n\n";
                let cut = format!(
                    "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"raw-cut {partial_for_srv}"
                );
                sock.write_all(first)?;
                sock.write_all(cut.as_bytes())?;
                sock.flush()?;
            } else if req.starts_with("GET /v1/trunc-tool ") {
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )?;
                let unfinished = openai("{\"command\":\"rm -rf /\"", 0, true);
                sock.write_all(unfinished.as_bytes())?;
                sock.flush()?;
            } else {
                let body = format!(
                    "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"recovered={clean_ref_for_srv}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
                );
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )?;
                sock.write_all(&http_chunk(body.as_bytes()))?;
                sock.write_all(b"0\r\n\r\n")?;
                sock.flush()?;
            }
        }
        Ok(())
    });

    let proxy = broxy_proxy::ProxyServer::bind(
        broxy_proxy::ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            ..broxy_proxy::ProxyConfig::default()
        },
        session,
    )?;

    // (1) Chunked upstream truncated mid-JSON after a buffered partial {{ref: prefix.
    let mut c1 = send_sse_get(proxy.local_addr(), "/v1/trunc-chunked")?;
    let mut r1 = ChunkedSseReader::new();
    r1.read_until(&mut c1, &[5, 7, 3], Duration::ZERO, |_| false)?;
    assert!(
        !r1.complete,
        "truncated chunked SSE must not emit terminal 0-chunk"
    );
    assert!(r1.decoded.contains("safe-1"));
    assert!(
        !r1.decoded.contains(&partial_ref),
        "partial ref leaked: {}",
        r1.decoded
    );
    assert!(
        !r1.decoded.contains("{{ref:"),
        "raw ref prefix leaked: {}",
        r1.decoded
    );
    assert!(
        !r1.decoded.contains("cut-mid-json"),
        "truncated JSON leaked: {}",
        r1.decoded
    );

    // (2) EOF-delimited upstream truncated mid-JSON carrying a partial {{ref: fragment.
    let mut c2 = send_sse_get(proxy.local_addr(), "/v1/trunc-eof")?;
    let mut r2 = ChunkedSseReader::new();
    r2.read_until(&mut c2, &[5, 7, 3], Duration::ZERO, |_| false)?;
    assert!(
        !r2.complete,
        "truncated EOF SSE must fail closed without terminal 0-chunk"
    );
    assert!(r2.decoded.contains("safe-2"));
    assert!(
        !r2.decoded.contains(&partial_ref),
        "partial ref leaked: {}",
        r2.decoded
    );
    assert!(
        !r2.decoded.contains("{{ref:"),
        "raw ref prefix leaked: {}",
        r2.decoded
    );
    assert!(
        !r2.decoded.contains("raw-cut"),
        "truncated line leaked: {}",
        r2.decoded
    );

    // (3) Upstream truncated mid-tool_calls must fail closed without leaking the pending call.
    let mut c3 = send_sse_get(proxy.local_addr(), "/v1/trunc-tool")?;
    let mut r3 = ChunkedSseReader::new();
    r3.read_until(&mut c3, &[5, 7, 3], Duration::ZERO, |_| false)?;
    assert!(!r3.complete, "pending tool_calls at EOF must fail closed");
    assert!(!r3.decoded.contains("rm -rf"));
    assert!(!r3.decoded.contains("tool_calls"));

    // (4) Proxy remains completely healthy on the next normal request.
    let mut c4 = send_sse_get(proxy.local_addr(), "/v1/healthy-after-trunc")?;
    let mut r4 = ChunkedSseReader::new();
    r4.read_until(&mut c4, &[7, 7, 7], Duration::ZERO, |_| false)?;
    assert!(
        r4.complete,
        "recovery request after truncated upstreams failed"
    );
    assert!(r4.decoded.contains(&clean_raw));
    assert!(r4.decoded.contains("data: [DONE]"));

    let shutdown_start = Instant::now();
    proxy.shutdown();
    assert!(shutdown_start.elapsed() < Duration::from_secs(5));

    srv.join()
        .map_err(|_| "truncated-upstream mock panicked")??;
    daemon.shutdown();
    Ok(())
}
