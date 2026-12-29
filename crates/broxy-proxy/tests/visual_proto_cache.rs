//! Isolated tests for cached `LazyLock<ScannerEngine>` verification in `broxy.visual.v1`
//! (`verify_visual_v1_response` / `verify_sanitized_payload`).

use std::thread;

use broxy_proxy::{
    VisualAlias, VisualDecision, VisualMediaKind, VisualResponse, verify_visual_v1_response,
};

const CLEAN_PNG: &[u8] = b"\x89PNG\r\n\x1a\nCLEAN_MASKED_PNG_BYTES";

fn sanitized_wire(
    request_id: &str,
    placeholder: &str,
    original: &str,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&VisualResponse::sanitized(
        request_id.to_owned(),
        VisualMediaKind::Png,
        CLEAN_PNG,
        vec![VisualAlias {
            placeholder: placeholder.to_owned(),
            original: original.to_owned(),
            kind: Some("org".to_owned()),
        }],
    ))
}

#[test]
fn verify_sanitized_payload_reuses_scanner_across_sequential_calls_and_blocks_secrets()
-> Result<(), Box<dyn std::error::Error>> {
    let clean_reply = sanitized_wire("req-loop", "@O1", "ООО «Синтез-Тест»")?;
    let embedded_secret = format!(
        "OPENAI_KEY={}-proj-{}",
        "sk", "1234567890abcdefghijklmnopqrstuvwxyz123456"
    );
    let secret_in_original = sanitized_wire("req-loop", "@O2", &embedded_secret)?;
    let secret_in_placeholder = sanitized_wire("req-loop", &embedded_secret, "Обычное название")?;
    let synth_handle = format!("{}{}", "{{ref:", "sec_0123456789}}");
    let handle_in_original = sanitized_wire("req-loop", "@O3", &synth_handle)?;

    for _ in 0..8 {
        assert!(matches!(
            verify_visual_v1_response("req-loop", VisualMediaKind::Png, &clean_reply),
            VisualDecision::Sanitized {
                media: VisualMediaKind::Png,
                ref bytes,
                ref aliases,
            } if bytes == CLEAN_PNG && aliases.len() == 1
        ));
        for forbidden in [
            &secret_in_original,
            &secret_in_placeholder,
            &handle_in_original,
        ] {
            assert_eq!(
                verify_visual_v1_response("req-loop", VisualMediaKind::Png, forbidden),
                VisualDecision::FailClosed("forbidden secret or blocked visual alias")
            );
        }
    }
    Ok(())
}

#[test]
fn verify_sanitized_payload_lazylock_scanner_is_consistent_under_concurrent_calls()
-> Result<(), Box<dyn std::error::Error>> {
    let clean_reply = sanitized_wire("req-mt", "@O1", "ООО «Синтез-Тест»")?;
    let embedded_secret = format!(
        "OPENAI_KEY={}-proj-{}",
        "sk", "1234567890abcdefghijklmnopqrstuvwxyz123456"
    );
    let secret_reply = sanitized_wire("req-mt", "@O2", &embedded_secret)?;

    let mut handles = Vec::new();
    for _ in 0..4 {
        let clean = clean_reply.clone();
        let secret = secret_reply.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..8 {
                assert!(matches!(
                    verify_visual_v1_response("req-mt", VisualMediaKind::Png, &clean),
                    VisualDecision::Sanitized {
                        media: VisualMediaKind::Png,
                        ref bytes,
                        ref aliases,
                    } if bytes == CLEAN_PNG && aliases.len() == 1
                ));
                assert_eq!(
                    verify_visual_v1_response("req-mt", VisualMediaKind::Png, &secret),
                    VisualDecision::FailClosed("forbidden secret or blocked visual alias")
                );
            }
        }));
    }
    for handle in handles {
        handle
            .join()
            .map_err(|_| "concurrent visual scanner worker panicked")?;
    }
    Ok(())
}
