//! End-to-end equivalence, immediate TTFB streaming, and mid-stream fail-closed burn tests
//! for batched RU SSE forwarding in `broxy-proxy`.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ChunkStep, ChunkedDecoder, ContourToggle, FreeTextGuardMode, IpcRequest, IpcResponse,
    ProxyConfig, ProxyError, ProxyRuntimeOptions, ProxyServer, RuEgressPolicy, RuGuardConfig,
    SessionDaemon, WireMicroTokens,
};
use broxy_ru_pii::RuEntityKind;
use broxy_scanner::{RehydratePolicy, ScanPolicy};
use broxy_vault::{RefHandle, RefKind, VaultConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CLEAN_SHA256: &str = "d7b9209a1725087d5e3840ef0b4004638f587bfa0c978e54dc10316e22b40046";

fn start_ru_proxy(
    upstream_addr: SocketAddr,
    daemon: &SessionDaemon,
) -> Result<ProxyServer, broxy_proxy::ProxyError> {
    ProxyServer::bind_with_options(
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
                free_text: FreeTextGuardMode::AllowAfterGate1Ack,
                wire_micro_tokens: ContourToggle::On,
                dictionary_entities: vec![(
                    RuEntityKind::EmployeeName,
                    "Соколов Петр Сергеевич".into(),
                )],
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        daemon.client(),
    )
}

fn post_json_request(body: &str) -> String {
    format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn read_http_request(conn: &mut TcpStream) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = conn.read(&mut tmp)?;
        if n == 0 {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = conn.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn decode_http_response_body(raw: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing HTTP header terminator")?;
    let head = std::str::from_utf8(&raw[..split])?;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK, got: {head}"
    );
    let body = &raw[split + 4..];
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut decoder = ChunkedDecoder::new(16 * 1024 * 1024);
        decoder.push(body)?;
        let mut out = Vec::new();
        loop {
            match decoder.next_step()? {
                ChunkStep::Data(chunk) => out.extend_from_slice(&chunk),
                ChunkStep::Complete => return Ok(out),
                ChunkStep::NeedMore => return Err("incomplete chunked SSE body".into()),
            }
        }
    }
    Ok(body.to_vec())
}

fn send_raw_bytes(addr: SocketAddr, wire: &str) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.write_all(wire.as_bytes())?;
    s.flush()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out)?;
    Ok(out)
}

fn write_sse_in_chunks(
    conn: &mut TcpStream,
    body: &[u8],
    chunk_size: Option<usize>,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(head.as_bytes())?;
    match chunk_size {
        None => conn.write_all(body)?,
        Some(size) => {
            for piece in body.chunks(size) {
                conn.write_all(piece)?;
                conn.flush()?;
            }
        }
    }
    conn.flush()
}

#[test]
fn ru_sse_1000_events_byte_identical_across_batch_and_small_chunk_splits() -> TestResult {
    let seed_req = format!(
        r#"{{"model":"gpt-5","messages":[{{"role":"user","content":"ИНН 7707083893 Соколов Петр Сергеевич {CLEAN_SHA256}"}}]}}"#
    );
    let ping_req = r#"{"model":"gpt-5","messages":[{"role":"user","content":"status 60.01"}]}"#;
    let verbatim_handle = RefHandle::build(RefKind::Pii, "deadbeef", b"Sokolov")?;
    let verbatim_token = format!("[Сотрудник:{}]", verbatim_handle.as_str());
    let attached_email = format!("email {}@P1.example", "user");

    let mut sse_body = Vec::with_capacity(140_000);
    for idx in 0..1000u32 {
        match idx % 5 {
            0 => {
                sse_body.extend_from_slice(b":ping\n\n");
                sse_body.extend_from_slice(
                    format!(
                        "data: {{\"id\":\"c1\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"#{idx} org @O1 emp @P1 sha @H1\"}}}}]}}\n\n"
                    )
                    .as_bytes(),
                );
            }
            1 => {
                sse_body.extend_from_slice(
                    format!(
                        "data: {{\"id\":\"c1\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"#{idx} clean text without any at-sign\"}}}}]}}\n\n"
                    )
                    .as_bytes(),
                );
            }
            2 => {
                sse_body.extend_from_slice(b":keepalive\n");
                sse_body.extend_from_slice(
                    format!(
                        "data: {{\"id\":\"c1\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"#{idx} lit @@O1 {attached_email}\"}}}}]}}\n\n"
                    )
                    .as_bytes(),
                );
            }
            3 => {
                sse_body.extend_from_slice(
                    format!(
                        "data: {{\"id\":\"c1\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"#{idx} {verbatim_token} @P1\"}}}}]}}\n\n"
                    )
                    .as_bytes(),
                );
            }
            _ => {
                sse_body.extend_from_slice(b"\n");
                sse_body.extend_from_slice(
                    format!(
                        "data: {{\"id\":\"c1\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"#{idx} trailing @O1\"}}}}]}}\n\n"
                    )
                    .as_bytes(),
                );
            }
        }
    }
    sse_body.extend_from_slice(b"data: [DONE]\n\n");
    assert!(
        sse_body.len() > 64 * 1024,
        "test body must exceed 64 KiB to exercise multi-batch splitting"
    );

    // Also verify mixed invalid UTF-8 comment line + valid @O1/@P1 neighboring lines.
    let mut mixed_utf8_body = Vec::new();
    mixed_utf8_body.extend_from_slice(
        b"data: {\"id\":\"u1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"before @O1\"}}]}\n\n",
    );
    mixed_utf8_body.extend_from_slice(b":invalid \xff\xfe comment\n");
    mixed_utf8_body.extend_from_slice(
        b"data: {\"id\":\"u1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"after @P1 @H1\"}}]}\n\n",
    );
    mixed_utf8_body.extend_from_slice(b"data: [DONE]\n\n");

    let chunk_modes: [Option<usize>; 4] = [None, Some(31), Some(7), Some(1)];
    let mixed_modes: [Option<usize>; 3] = [None, Some(7), Some(1)];
    let expected_body = sse_body.clone();
    let expected_mixed = mixed_utf8_body.clone();

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || -> Result<String, String> {
        // 1. Seed request returning simple JSON so @O1, @P1, @H1 are registered in RuGuardActor.
        let (mut c, _) = upstream.accept().map_err(|e| e.to_string())?;
        let seen_seed = read_http_request(&mut c).map_err(|e| e.to_string())?;
        let ok = r#"{"choices":[{"message":{"content":"seeded"}}]}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}",
            ok.len()
        );
        c.write_all(reply.as_bytes()).map_err(|e| e.to_string())?;
        drop(c);

        // 2. Four 1000-event SSE deliveries (whole, 31B, 7B, 1B).
        for mode in chunk_modes {
            let (mut c, _) = upstream.accept().map_err(|e| e.to_string())?;
            let _ = read_http_request(&mut c).map_err(|e| e.to_string())?;
            write_sse_in_chunks(&mut c, &expected_body, mode).map_err(|e| e.to_string())?;
        }

        // 3. Three mixed invalid-UTF-8 SSE deliveries (whole, 7B, 1B).
        for mode in mixed_modes {
            let (mut c, _) = upstream.accept().map_err(|e| e.to_string())?;
            let _ = read_http_request(&mut c).map_err(|e| e.to_string())?;
            write_sse_in_chunks(&mut c, &expected_mixed, mode).map_err(|e| e.to_string())?;
        }
        Ok(seen_seed)
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = start_ru_proxy(upstream_addr, &daemon)?;

    let seed_resp = send_raw_bytes(proxy.local_addr(), &post_json_request(&seed_req))?;
    assert!(String::from_utf8_lossy(&seed_resp).starts_with("HTTP/1.1 200 OK"));

    let mut outputs = Vec::new();
    for _ in chunk_modes {
        let raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req))?;
        outputs.push(decode_http_response_body(&raw)?);
    }

    let baseline = &outputs[0];
    for (idx, actual) in outputs.iter().enumerate().skip(1) {
        assert_eq!(
            actual, baseline,
            "1000-event SSE output diverged for chunk mode index {idx}"
        );
    }
    let text = std::str::from_utf8(baseline)?;
    assert!(
        text.contains("{{ref:org_"),
        "expected decoded @O1 canonical org handle"
    );
    assert!(
        text.contains("[Сотрудник:{{ref:pii_"),
        "expected decoded @P1 canonical employee token"
    );
    assert!(
        text.contains(CLEAN_SHA256),
        "expected clean @H1 rehydrated to SHA-256"
    );
    assert!(
        text.contains("lit @O1"),
        "expected @@O1 unescaped to literal @O1"
    );
    assert!(
        text.contains(&attached_email),
        "email-attached @P1 must not expand"
    );
    assert!(
        text.contains(&verbatim_token),
        "verbatim canonical token preserved"
    );
    assert!(
        text.contains("data: [DONE]"),
        "terminal [DONE] frame preserved"
    );

    let mut mixed_outputs = Vec::new();
    for _ in mixed_modes {
        let raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req))?;
        mixed_outputs.push(decode_http_response_body(&raw)?);
    }
    for (idx, actual) in mixed_outputs.iter().enumerate().skip(1) {
        assert_eq!(
            actual, &mixed_outputs[0],
            "mixed invalid-UTF8 SSE output diverged for mode index {idx}"
        );
    }
    let mixed_text = String::from_utf8_lossy(&mixed_outputs[0]);
    assert!(
        mixed_text.contains("{{ref:org_"),
        "valid line before invalid UTF-8 must still decode @O1"
    );
    assert!(
        mixed_text.contains(CLEAN_SHA256),
        "valid line after invalid UTF-8 must still decode @H1"
    );

    proxy.shutdown();
    daemon.shutdown();
    let seen_seed = srv.join().map_err(|_| "upstream panicked")??;
    assert!(seen_seed.contains("@O1") && seen_seed.contains("@P1") && seen_seed.contains("@H1"));
    Ok(())
}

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

    let seed_resp = send_raw_bytes(proxy.local_addr(), &post_json_request(seed_req))?;
    assert!(String::from_utf8_lossy(&seed_resp).starts_with("HTTP/1.1 200 OK"));

    // Verify immediate delivery of Event 1 (@O1) while upstream stays open.
    let mut s1 = TcpStream::connect(proxy.local_addr())?;
    s1.set_read_timeout(Some(Duration::from_secs(2)))?;
    s1.write_all(post_json_request(ping_req).as_bytes())?;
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
    s2.write_all(post_json_request(ping_req).as_bytes())?;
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
    let seed_req = format!(
        r#"{{"model":"gpt-5","messages":[{{"role":"user","content":"ИНН 7707083893 {CLEAN_SHA256}"}}]}}"#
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

    let seed_resp = send_raw_bytes(proxy.local_addr(), &post_json_request(&seed_req))?;
    assert!(String::from_utf8_lossy(&seed_resp).starts_with("HTTP/1.1 200 OK"));

    let mut client = TcpStream::connect(proxy.local_addr())?;
    client.set_read_timeout(Some(Duration::from_secs(3)))?;
    client.write_all(post_json_request(ping_req).as_bytes())?;
    client.flush()?;

    // Read until Event 1 (pre-burn) has arrived and expanded @O1 and rehydrated @H1.
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    while !String::from_utf8_lossy(&raw).contains(CLEAN_SHA256) {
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
        !post_segment.contains("{{ref:org_") && !post_segment.contains(CLEAN_SHA256),
        "post-burn stream leaked pre-burn alias or rehydrated hash: {post_segment}"
    );

    proxy.shutdown();
    daemon.shutdown();
    srv.join().map_err(|_| "upstream panicked")??;
    Ok(())
}

#[test]
fn ru_sse_mid_line_eof_premature_close_and_connection_state_reset() -> TestResult {
    let seed_req = format!(
        r#"{{"model":"gpt-5","messages":[{{"role":"user","content":"ИНН 7707083893 {CLEAN_SHA256}"}}]}}"#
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

    let seed_resp = send_raw_bytes(proxy.local_addr(), &post_json_request(&seed_req))?;
    assert!(String::from_utf8_lossy(&seed_resp).starts_with("HTTP/1.1 200 OK"));

    // Mid-line EOF without trailing `\n` delivers both Event 1 and decoded Event 2 cleanly.
    let eof_raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req))?;
    let eof_body = String::from_utf8(decode_http_response_body(&eof_raw)?)?;
    assert!(
        eof_body.contains("first ") && eof_body.contains("{{ref:org_"),
        "missing first event before mid-line EOF: {eof_body}"
    );
    assert!(
        eof_body.contains("tail-no-nl ") && eof_body.contains(CLEAN_SHA256),
        "trailing incomplete SSE line was lost or not decoded on EOF: {eof_body}"
    );

    // Premature chunked close mid-line aborts without emitting terminal `0\r\n\r\n`.
    let cut_raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req))?;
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
    let fresh_raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req))?;
    let fresh_body = String::from_utf8(decode_http_response_body(&fresh_raw)?)?;
    assert!(
        fresh_body.contains("clean ")
            && fresh_body.contains("{{ref:org_")
            && fresh_body.contains(CLEAN_SHA256)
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
    let get_sse = "GET /v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

    // Phase 1 (`normal`): all 7 cases succeed and terminate cleanly with `0\r\n\r\n`.
    for (name, _, marker) in cases {
        let raw = send_raw_bytes(proxy.local_addr(), get_sse)?;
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
        let raw = send_raw_bytes(proxy.local_addr(), get_sse)?;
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
        let raw = send_raw_bytes(proxy.local_addr(), get_sse)?;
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
