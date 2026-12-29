use super::*;

#[test]
fn slow_client_chunked_sse_with_boundary_secrets_and_refs_matches_full_delivery()
-> Result<(), Box<dyn std::error::Error>> {
    let secret_head = format!("{}-pro", "sk");
    let secret_mid = "j-1234567890abcdefg";
    let secret_tail = "hijklmnopqrstuvwxyz123456";
    let full_secret = format!("{secret_head}{secret_mid}{secret_tail}");

    // (a1) Real secret split across consecutive OpenAI + Anthropic SSE deltas and TCP chunk cuts.
    let redact_stream = concat!(
        r#"data: {  "model" : "gpt-5" , "id" : "cmpl-slow" , "created" : 1701 , "choices" : [ { "index" : 0 , "delta" : { "role" : "assistant" } , "finish_reason" : null } ]  }"#,
        "\n\n",
    )
    .to_owned()
        + &format!(
            "data: {{\"id\":\"cmpl-slow\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"prefix {secret_head}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-slow\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{secret_mid}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-slow\",\"model\":\"gpt-5\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{secret_tail} suffix\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + "data: {  \"choices\" : [ { \"index\" : 0 , \"delta\" : {} , \"finish_reason\" : \"stop\" } ] , \"score\" : 1.2300  }\n\n"
        + "data: [DONE]\n\n";

    for enabled in [false, true] {
        let mut baseline_vault = seeded_vault();
        let baseline = drive_sse_chunked(
            SseMode::Redact,
            enabled,
            redact_stream.as_bytes(),
            redact_stream.len(),
            &mut baseline_vault,
        )?;
        assert!(
            !baseline.contains(&full_secret),
            "full secret leaked for enabled={enabled}"
        );
        assert!(
            !baseline.contains(secret_mid),
            "partial secret leaked for enabled={enabled}"
        );
        assert!(
            baseline.contains("{{ref:sec_"),
            "redacted handle missing for enabled={enabled}"
        );
        assert!(baseline.contains("prefix ") && baseline.contains(" suffix"));
        assert!(baseline.contains(r#""score" : 1.2300"#));

        for chunk_size in [1usize, 7, 31] {
            let mut v = seeded_vault();
            let actual = drive_sse_chunked(
                SseMode::Redact,
                enabled,
                redact_stream.as_bytes(),
                chunk_size,
                &mut v,
            )?;
            assert_eq!(
                actual, baseline,
                "redact chunk drift for enabled={enabled}, chunk_size={chunk_size}"
            );
        }
    }

    // (a2) Clean and tainted {{ref:...}} handles split across delta and TCP chunk boundaries.
    let mut setup_vault = seeded_vault();
    let clean_raw = "cd".repeat(32);
    let clean_handle = setup_vault.put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes(), 1)?;
    let tainted_raw = format!(
        "{}-proj-{}",
        "sk", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
    );
    let tainted_handle =
        setup_vault.put(broxy_vault::RefKind::Secret, tainted_raw.as_bytes(), 1)?;

    let clean_str = clean_handle.as_str();
    let (c1, c_rest) = clean_str.split_at(5);
    let (c2, c3) = c_rest.split_at(10);
    let tainted_str = tainted_handle.as_str();
    let (t1, t2) = tainted_str.split_at(7);

    let untouched_head = r#"data: {  "z_keep" : 1.2300 , "model" : "gpt-5" , "id" : "cmpl-ref" , "choices" : [ { "index" : 0 , "delta" : { "content" : "Hello \u0434\u043e\u043c" } , "finish_reason" : null } ]  }"#;
    let rehydrate_stream = format!("{untouched_head}\n\n")
        + &format!(
            "data: {{\"id\":\"cmpl-ref\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"sha={c1}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-ref\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{c2}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-ref\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{c3} sec={t1}\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + &format!(
            "data: {{\"id\":\"cmpl-ref\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{t2} end\"}},\"finish_reason\":null}}]}}\n\n"
        )
        + "event: content_block_delta\n"
        + &format!(
            "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"a={c1}{c2}\"}}}}\n\n"
        )
        + "event: content_block_delta\n"
        + &format!(
            "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{c3}\"}}}}\n\n"
        )
        + "data: [DONE]\n\n";

    for enabled in [false, true] {
        let mut baseline_vault = seeded_vault();
        let _ = baseline_vault.put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes(), 1)?;
        let _ = baseline_vault.put(broxy_vault::RefKind::Secret, tainted_raw.as_bytes(), 1)?;
        let baseline = drive_sse_chunked(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            enabled,
            rehydrate_stream.as_bytes(),
            rehydrate_stream.len(),
            &mut baseline_vault,
        )?;
        assert!(baseline.starts_with(&format!("{untouched_head}\n\n")));
        assert_eq!(baseline.matches(&clean_raw).count(), 2);
        assert!(baseline.contains(tainted_str));
        assert!(
            !baseline.contains(&tainted_raw),
            "tainted secret leaked for enabled={enabled}"
        );

        for chunk_size in [1usize, 7, 31] {
            let mut v = seeded_vault();
            let _ = v.put(broxy_vault::RefKind::Sha256, clean_raw.as_bytes(), 1)?;
            let _ = v.put(broxy_vault::RefKind::Secret, tainted_raw.as_bytes(), 1)?;
            let actual = drive_sse_chunked(
                SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                enabled,
                rehydrate_stream.as_bytes(),
                chunk_size,
                &mut v,
            )?;
            assert_eq!(
                actual, baseline,
                "rehydrate chunk drift for enabled={enabled}, chunk_size={chunk_size}"
            );
        }
    }
    Ok(())
}

#[test]
fn abrupt_sse_eof_without_delimiter_or_mid_data_line_never_leaks_and_matches_across_cuts()
-> Result<(), Box<dyn std::error::Error>> {
    let secret = format!(
        "{}-proj-{}",
        "sk", "9876543210abcdefghijklmnopqrstuvwxyz654321"
    );

    // (b1) EOF without trailing \n\n on a complete unchanged JSON frame & on a secret frame.
    let no_delim_unchanged = r#"data: {  "z_keep" : 1.2300 , "choices" : [ { "index" : 0 , "delta" : { "content" : "Hello \u0434\u043e\u043c" } , "finish_reason" : null } ]  }"#;
    let no_delim_secret = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"leak={secret}\"}}}}]}}"
    );
    // (b2) Sudden EOF mid-data line (truncated JSON carrying a secret / partial ref).
    let truncated_secret_json =
        format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"mid={secret}");
    let truncated_prefix = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi";
    let truncated_handle_tail = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"{{ref:sha_abcd\"}}]}\n\n",
        "data: ",
    );

    for enabled in [false, true] {
        // Unterminated unchanged JSON frame on EOF preserves exact wire formatting in Rehydrate.
        let mut base_v = seeded_vault();
        let base_unchanged = drive_sse_chunked(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            enabled,
            no_delim_unchanged.as_bytes(),
            no_delim_unchanged.len(),
            &mut base_v,
        )?;
        assert_eq!(base_unchanged, format!("{no_delim_unchanged}\n\n"));
        for chunk_size in [1usize, 7, 31] {
            let mut v = seeded_vault();
            assert_eq!(
                drive_sse_chunked(
                    SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                    enabled,
                    no_delim_unchanged.as_bytes(),
                    chunk_size,
                    &mut v,
                )?,
                base_unchanged
            );
        }

        // Unterminated secret JSON frame AND truncated mid-data JSON line both redact on EOF with 0 leaks.
        for wire in [no_delim_secret.as_str(), truncated_secret_json.as_str()] {
            let mut bv = seeded_vault();
            let baseline = drive_sse_chunked(
                SseMode::Redact,
                enabled,
                wire.as_bytes(),
                wire.len(),
                &mut bv,
            )?;
            assert!(
                !baseline.contains(&secret),
                "secret leaked on EOF for enabled={enabled}"
            );
            assert!(
                baseline.contains("{{ref:sec_"),
                "handle missing on EOF for enabled={enabled}"
            );
            for chunk_size in [1usize, 7, 31] {
                let mut v = seeded_vault();
                let actual = drive_sse_chunked(
                    SseMode::Redact,
                    enabled,
                    wire.as_bytes(),
                    chunk_size,
                    &mut v,
                )?;
                assert_eq!(
                    actual, baseline,
                    "EOF redact drift for chunk_size={chunk_size}"
                );
            }
        }

        // Truncated JSON mid-data line in Rehydrate mode fails closed across every chunk size.
        for chunk_size in [1usize, 7, 31, truncated_prefix.len()] {
            let mut v = seeded_vault();
            let err = drive_sse_chunked(
                SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                enabled,
                truncated_prefix.as_bytes(),
                chunk_size,
                &mut v,
            );
            assert!(
                matches!(err, Err(ProxyError::InvalidHttp(_))),
                "truncated Rehydrate JSON must fail closed for enabled={enabled}, chunk_size={chunk_size}"
            );
        }

        // Partial {{ref: token followed by abrupt trailing `data: ` at EOF flushes safely without panic.
        let mut hv = seeded_vault();
        let base_tail = drive_sse_chunked(
            SseMode::Rehydrate(RehydratePolicy::CleanOnly),
            enabled,
            truncated_handle_tail.as_bytes(),
            truncated_handle_tail.len(),
            &mut hv,
        )?;
        assert!(base_tail.contains("{{ref:sha_abcd"));
        for chunk_size in [1usize, 7, 31] {
            let mut v = seeded_vault();
            assert_eq!(
                drive_sse_chunked(
                    SseMode::Rehydrate(RehydratePolicy::CleanOnly),
                    enabled,
                    truncated_handle_tail.as_bytes(),
                    chunk_size,
                    &mut v,
                )?,
                base_tail
            );
        }
    }
    Ok(())
}
