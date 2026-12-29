use super::*;

#[test]
fn live_proxy_slow_client_micro_fragmented_sse_streams_before_eof_in_order()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::Duration;

    let daemon = broxy_proxy::SessionDaemon::spawn(
        broxy_vault::VaultConfig::default(),
        ScanPolicy::default(),
        broxy_ops::AntiSpinConfig::default(),
    )?;
    let session = daemon.client();
    let clean_raw = "ef".repeat(32);
    let clean_handle = session.vault_put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes())?;
    let tainted_raw = format!(
        "{}-proj-{}",
        "sk", "slowclientsecret1234567890abcdefghijklmno"
    );
    let tainted_handle = session.vault_put(broxy_vault::RefKind::Secret, tainted_raw.as_bytes())?;

    let (c1, c2) = clean_handle.as_str().split_at(9);
    let tainted_str = tainted_handle.as_str().to_owned();
    let untouched_head = r#"data: {  "z_keep" : 1.2300 , "model" : "gpt-5" , "id" : "cmpl-live" , "choices" : [ { "index" : 0 , "delta" : { "content" : "Hello \u0434\u043e\u043c" } , "finish_reason" : null } ]  }"#;
    let allowed_fragment =
        r#"{ "index": 0, "function" : { "arguments" : "{\"cmd\":\"pwd\"}", "name" : "bash" } }"#;

    let early_sse = format!("{untouched_head}\n\n")
        + &format!(
            "data: {{\"id\":\"cmpl-live\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"sha={c1}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-live\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{c2} sec={tainted_str}\"}},\"finish_reason\":null}}]}}\n\n"
        );
    let late_sse = format!(
        "data: {{\"id\":\"cmpl-live\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{allowed_fragment}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\n"
    ) + "data: [DONE]\n\n";

    let fragment_pattern = [1usize, 3, 5, 7, 2, 4, 6];
    let full_raw_sse = format!("{early_sse}{late_sse}");

    for enabled in [false, true] {
        let upstream = TcpListener::bind("127.0.0.1:0")?;
        let upstream_addr = upstream.local_addr()?;
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let early_copy = early_sse.clone();
        let late_copy = late_sse.clone();

        let srv = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut sock, _) = upstream.accept()?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            sock.set_write_timeout(Some(Duration::from_secs(5)))?;
            let _req = drain_http_request(&mut sock)?;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )?;
            sock.flush()?;
            write_micro_fragmented(
                &mut sock,
                &http_chunk(early_copy.as_bytes()),
                &fragment_pattern,
            )?;
            let _released = release_rx.recv_timeout(Duration::from_secs(5));
            write_micro_fragmented(
                &mut sock,
                &http_chunk(late_copy.as_bytes()),
                &fragment_pattern,
            )?;
            write_micro_fragmented(&mut sock, b"0\r\n\r\n", &[1, 2, 3])?;
            Ok(())
        });

        let proxy = broxy_proxy::ProxyServer::bind_with_options(
            broxy_proxy::ProxyConfig {
                listen_addr: "127.0.0.1:0".into(),
                upstream_url: format!("http://{upstream_addr}"),
                ..broxy_proxy::ProxyConfig::default()
            },
            broxy_proxy::ProxyRuntimeOptions {
                tool_guard: broxy_proxy::ToolGuardPolicy {
                    enabled,
                    ..Default::default()
                },
                ..broxy_proxy::ProxyRuntimeOptions::default()
            },
            session.clone(),
        )?;

        let mut client = send_sse_get(proxy.local_addr(), "/v1/chat/completions")?;
        let mut reader = ChunkedSseReader::new();

        // Read slowly in 1..=7 byte chunks BEFORE upstream is released to send the tail or EOF.
        reader.read_until(
            &mut client,
            &fragment_pattern,
            Duration::from_millis(1),
            |decoded| decoded.contains(&clean_raw) && decoded.contains(&tainted_str),
        )?;
        assert!(
            !reader.complete,
            "stream ended prematurely before barrier release (enabled={enabled})"
        );
        assert!(
            reader.decoded.starts_with(&format!("{untouched_head}\n\n")),
            "untouched SSE event drifted before EOF (enabled={enabled}): {}",
            reader.decoded
        );
        assert!(
            reader.decoded.contains(&clean_raw) && reader.decoded.contains(&tainted_str),
            "early clean/tainted events were held until EOF (enabled={enabled})"
        );
        assert!(
            !reader.decoded.contains(&tainted_raw),
            "tainted secret leaked before EOF (enabled={enabled})"
        );

        // Release upstream to send the tool_calls delta + [DONE] + chunked terminator.
        release_tx.send(())?;
        reader.read_until(
            &mut client,
            &fragment_pattern,
            Duration::from_millis(1),
            |_| false,
        )?;
        assert!(
            reader.complete,
            "missing terminal HTTP chunk (enabled={enabled})"
        );
        assert!(
            reader
                .head
                .as_deref()
                .is_some_and(|h| h.starts_with("HTTP/1.1 200 OK"))
        );

        // Exact order preserved: untouched -> clean_raw -> tainted_handle -> allowed tool_calls -> [DONE].
        let pos_hello = reader
            .decoded
            .find(r#"Hello \u0434\u043e\u043c"#)
            .ok_or("missing hello")?;
        let pos_clean = reader.decoded.find(&clean_raw).ok_or("missing clean_raw")?;
        let pos_tainted = reader
            .decoded
            .find(&tainted_str)
            .ok_or("missing tainted handle")?;
        let pos_tool = reader
            .decoded
            .find(allowed_fragment)
            .ok_or("missing tool fragment")?;
        let pos_done = reader
            .decoded
            .find("data: [DONE]")
            .ok_or("missing [DONE]")?;
        assert!(
            pos_hello < pos_clean
                && pos_clean < pos_tainted
                && pos_tainted < pos_tool
                && pos_tool < pos_done,
            "SSE event order corrupted (enabled={enabled}): {}",
            reader.decoded
        );

        // Byte-for-byte parity with direct SseStreamProcessor over the unfragmented stream.
        let mut expected_sse = SseStreamProcessor::with_tool_guard(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            broxy_proxy::ToolGuardPolicy {
                enabled,
                ..Default::default()
            },
        );
        let mut expected_bytes = expected_sse.push_bytes(
            full_raw_sse.as_bytes(),
            shared_engine(),
            &ScanPolicy::default(),
            &mut |k, b| session.vault_put(k, b),
            &mut |h| session.vault_resolve_clean(h),
        )?;
        expected_bytes.extend(expected_sse.flush(
            shared_engine(),
            &ScanPolicy::default(),
            &mut |k, b| session.vault_put(k, b),
            &mut |h| session.vault_resolve_clean(h),
        )?);
        assert_eq!(
            reader.decoded,
            String::from_utf8(expected_bytes)?,
            "live slow-client proxy output drifted from SseStreamProcessor (enabled={enabled})"
        );

        proxy.shutdown();
        srv.join()
            .map_err(|_| "slow-client mock upstream panicked")??;
    }

    daemon.shutdown();
    Ok(())
}
