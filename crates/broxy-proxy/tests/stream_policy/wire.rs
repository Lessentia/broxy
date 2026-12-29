use super::*;

#[test]
fn unchanged_sse_chunks_preserve_exact_wire_format_in_both_tool_guard_modes()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let unchanged_rehydrate = concat!(
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : { "role" : "assistant" } , "finish_reason" : null } ]  }"#,
        "\n\n",
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : { "content" : "Hello \u0434\u043e\u043c" } , "finish_reason" : null } ]  }"#,
        "\n\n",
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : {} , "finish_reason" : "stop" } ] , "score" : 1.2300  }"#,
        "\n\n",
        "event: content_block_delta\n",
        r#"data: {  "delta" : { "text" : "Plain \u0434\u043e\u043c" , "type" : "text_delta" } , "index" : 0 , "type" : "content_block_delta"  }"#,
        "\n\n",
    );
    let unchanged_redact_meta = concat!(
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : { "role" : "assistant" } , "finish_reason" : null } ]  }"#,
        "\n\n",
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-1" , "created" : 1700 , "choices" : [ { "index" : 0 , "delta" : {} , "finish_reason" : "stop" } ] , "score" : 1.2300  }"#,
        "\n\n",
    );

    for enabled in [false, true] {
        for (mode, wire_in) in [
            (
                SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                unchanged_rehydrate,
            ),
            (SseMode::Redact, unchanged_redact_meta),
        ] {
            let mut sse = SseStreamProcessor::with_tool_guard(
                mode,
                broxy_proxy::ToolGuardPolicy {
                    enabled,
                    ..Default::default()
                },
            );
            let mut out = sse.push_bytes(
                wire_in.as_bytes(),
                engine,
                &policy,
                &mut |_, _| Err(VaultError::Sealed),
                &mut |_| Err(VaultError::Sealed),
            )?;
            out.extend(sse.flush(
                engine,
                &policy,
                &mut |_, _| Err(VaultError::Sealed),
                &mut |_| Err(VaultError::Sealed),
            )?);
            assert_eq!(
                String::from_utf8(out)?,
                wire_in,
                "exact wire format drifted for enabled={enabled}, mode={mode:?}"
            );
        }
    }

    // Changed chunks still transform accurately: Redact secret, Rehydrate clean handle, block bad tool call.
    let secret = format!(
        "{}-proj-{}",
        "sk", "1234567890abcdefghijklmnopqrstuvwxyz123456"
    );
    let secret_chunk = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"key={secret}\"}}}}]}}\n\n"
    );
    let mut vault = broxy_vault::Vault::with_salt(
        broxy_vault::VaultConfig::default(),
        broxy_vault::SessionSalt::from_bytes([17u8; 32]),
    );
    for enabled in [false, true] {
        let mut sse = SseStreamProcessor::with_tool_guard(
            SseMode::Redact,
            broxy_proxy::ToolGuardPolicy {
                enabled,
                ..Default::default()
            },
        );
        let mut out = sse.push_bytes(
            secret_chunk.as_bytes(),
            engine,
            &policy,
            &mut |kind, raw| vault.put(kind, raw, 1),
            &mut |_| Err(VaultError::Sealed),
        )?;
        out.extend(sse.flush(
            engine,
            &policy,
            &mut |kind, raw| vault.put(kind, raw, 1),
            &mut |_| Err(VaultError::Sealed),
        )?);
        let wire = String::from_utf8(out)?;
        assert!(
            !wire.contains(&secret),
            "secret leaked for enabled={enabled}"
        );
        assert!(
            wire.contains("{{ref:sec_"),
            "handle missing for enabled={enabled}"
        );
    }

    let clean_raw = "ab".repeat(32);
    let clean_handle = vault.put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes(), 1)?;
    let rehydrate_chunk = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"sha={}\"}}}}]}}\n\n",
        clean_handle.as_str()
    );
    for enabled in [false, true] {
        let mut sse = SseStreamProcessor::with_tool_guard(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            broxy_proxy::ToolGuardPolicy {
                enabled,
                ..Default::default()
            },
        );
        let mut out = sse.push_bytes(
            rehydrate_chunk.as_bytes(),
            engine,
            &policy,
            &mut |_, _| Err(VaultError::Sealed),
            &mut |handle| {
                let cap = broxy_vault::CleanResolveCap::try_new(handle.clone())?;
                vault.resolve_clean(cap, 1).map(<[u8]>::to_vec)
            },
        )?;
        out.extend(sse.flush(
            engine,
            &policy,
            &mut |_, _| Err(VaultError::Sealed),
            &mut |handle| {
                let cap = broxy_vault::CleanResolveCap::try_new(handle.clone())?;
                vault.resolve_clean(cap, 1).map(<[u8]>::to_vec)
            },
        )?);
        let wire = String::from_utf8(out)?;
        assert!(
            wire.contains(&clean_raw),
            "clean handle not restored for enabled={enabled}"
        );
    }

    let blocked = run(
        &(openai(BAD, 0, true)
            + &frame(json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}))),
        &[64],
    )?;
    assert!(blocked.contains("BROXY BLOCKED TOOL CALL"));
    assert!(blocked.contains(r#""finish_reason":"stop""#));
    assert!(!blocked.contains("rm -rf"));
    Ok(())
}
