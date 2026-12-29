use super::*;

#[test]
fn ru_sse_1000_events_byte_identical_across_batch_and_small_chunk_splits() -> TestResult {
    let clean_sha256 = broxy_ops::domain::compare::sha256_hex(b"synthetic event stream");
    let seed_req = format!(
        r#"{{"model":"gpt-5","messages":[{{"role":"user","content":"ИНН 7707083893 Соколов Петр Сергеевич {clean_sha256}"}}]}}"#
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

    let seed_resp = send_raw_bytes(proxy.local_addr(), &post_json_request(&seed_req)?)?;
    assert!(String::from_utf8_lossy(&seed_resp).starts_with("HTTP/1.1 200 OK"));

    let mut outputs = Vec::new();
    for _ in chunk_modes {
        let raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req)?)?;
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
    let mut events = text.lines().filter_map(|line| line.strip_prefix("data: "));
    for index in 0..1000 {
        let event = events.next().ok_or("missing streamed event")?;
        let data: serde_json::Value = serde_json::from_str(event)?;
        let content = data["choices"][0]["delta"]["content"]
            .as_str()
            .ok_or("missing event content")?;
        assert!(content.starts_with(&format!("#{index} ")), "event {index}");
    }
    assert_eq!(events.next(), Some("[DONE]"));
    assert_eq!(events.next(), None);
    assert!(
        text.contains("{{ref:org_"),
        "expected decoded @O1 canonical org handle"
    );
    assert!(
        text.contains("[Сотрудник:{{ref:pii_"),
        "expected decoded @P1 canonical employee token"
    );
    assert!(
        text.contains(&clean_sha256),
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
        let raw = send_raw_bytes(proxy.local_addr(), &post_json_request(ping_req)?)?;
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
        mixed_text.contains(&clean_sha256),
        "valid line after invalid UTF-8 must still decode @H1"
    );

    proxy.shutdown();
    daemon.shutdown();
    let seen_seed = srv.join().map_err(|_| "upstream panicked")??;
    assert!(seen_seed.contains("@O1") && seen_seed.contains("@P1") && seen_seed.contains("@H1"));
    Ok(())
}
