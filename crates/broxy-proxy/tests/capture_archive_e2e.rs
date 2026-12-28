//! End-to-end daemon tests for compressed block-RAM overflow capture (`CaptureChunk`/`CaptureFinish`).

use std::error::Error;
use std::num::NonZeroUsize;

use broxy_logzoom::{ByteBudget, Context, LogView, ReportMode, ViewFormat};
use broxy_proxy::{CaptureFinish, IpcRequest, IpcResponse, IpcTermination, SessionDaemon};

type TestResult = Result<(), Box<dyn Error>>;

const SECRET_MARKER: &str = "SYNTHETIC_BROXY_CAPTURE_SECRET_VALUE";

fn send_chunks(
    client: &broxy_proxy::SessionClient,
    payload: &str,
    chunk_bytes: usize,
) -> Result<broxy_proxy::CaptureId, Box<dyn Error>> {
    let mut capture_id = None;
    let mut pos = 0usize;
    while pos < payload.len() {
        let mut end = (pos + chunk_bytes).min(payload.len());
        while end < payload.len() && !payload.is_char_boundary(end) {
            end += 1;
        }
        let chunk = payload.get(pos..end).unwrap_or("").to_owned();
        let reply = client.handle_ipc(IpcRequest::CaptureChunk {
            capture_id: capture_id.clone(),
            chunk,
        })?;
        match reply {
            IpcResponse::CaptureOpened { capture_id: id } => capture_id = Some(id),
            IpcResponse::Ok => {}
            other => return Err(format!("unexpected CaptureChunk reply: {other:?}").into()),
        }
        pos = end;
    }
    capture_id.ok_or_else(|| "empty capture".into())
}

#[test]
fn daemon_capture_retains_full_compressible_middle_and_honestly_discloses_noise_overflow()
-> TestResult {
    let daemon = SessionDaemon::spawn_default()?;
    let client = daemon.client();

    // 1) >1 MiB compressible stream with redacted secret + needles at 5%, 45%, 55%, 95%.
    let total_lines = 18_000usize;
    let mut payload = String::with_capacity(total_lines * 70);
    let secret_json = serde_json::json!({"token": SECRET_MARKER, "step": "init"}).to_string();
    payload.push_str(&format!("init {secret_json}\n"));
    let target_lines = [900usize, 8100, 9900, 17_100];
    for line_no in 2..=total_lines {
        if let Some(pos) = target_lines.iter().position(|&n| n == line_no) {
            payload.push_str(&format!(
                "ts=2026-01-01T00:00:00Z svc=api key=E2E_NEEDLE_{pos} status=ok ms=9\n"
            ));
        } else {
            payload.push_str(&format!(
                "ts=2026-01-01T00:00:00Z svc=api key=item_{line_no:05} status=ok ms=9\n"
            ));
        }
    }
    assert!(payload.len() > 1024 * 1024);

    let capture_id = send_chunks(&client, &payload, 256 * 1024)?;
    let IpcResponse::Presented {
        text,
        omitted_lines,
        log_ref,
        ..
    } = client.handle_ipc(IpcRequest::CaptureFinish(CaptureFinish {
        capture_id,
        termination: IpcTermination::Success,
        spin: None,
        mode: ReportMode::Agent,
        store_log: true,
    }))?
    else {
        return Err("expected Presented".into());
    };
    assert_eq!(omitted_lines, 0);
    assert!(!text.contains(SECRET_MARKER), "secret leaked into digest");
    assert!(
        !text.contains("capture truncated"),
        "lossless archive claimed truncated: {text}"
    );
    assert!(
        text.contains("summary excerpt (full archive retained)"),
        "expected full-archive excerpt note: {text}"
    );
    let handle = log_ref.ok_or("expected stored log_ref")?;

    // Every middle needle (45%, 55%) is recovered with exact line number and notice == None.
    for (idx, &expected_line) in target_lines.iter().enumerate() {
        let needle = format!("E2E_NEEDLE_{idx}");
        let IpcResponse::Presented {
            text: grep_text,
            notice,
            ..
        } = client.handle_ipc(IpcRequest::LogView {
            handle: handle.as_str().to_owned(),
            view: LogView::Grep {
                pattern: needle.clone(),
                max_matches: 5,
                from: NonZeroUsize::MIN,
                context: Context::try_from(0)?,
                output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
            },
        })?
        else {
            return Err("expected Presented from LogView".into());
        };
        assert_eq!(notice, None, "unexpected truncation notice on {needle}");
        assert!(
            grep_text.starts_with(&format!("{expected_line}: ")) && grep_text.contains(&needle),
            "bad grep hit for {needle}: {grep_text}"
        );
    }

    // Negative control proves absence on complete BlockLog.
    let IpcResponse::Presented {
        text: absent_text,
        notice: absent_notice,
        ..
    } = client.handle_ipc(IpcRequest::LogView {
        handle: handle.as_str().to_owned(),
        view: LogView::Grep {
            pattern: "ABSENT_E2E_CONTROL_KEY".to_owned(),
            max_matches: 5,
            from: NonZeroUsize::MIN,
            context: Context::try_from(0)?,
            output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
        },
    })?
    else {
        return Err("expected Presented".into());
    };
    assert!(absent_text.is_empty());
    assert_eq!(absent_notice, None);

    // Slice raw on line 8100 (45% middle) returns exact line without notice.
    let IpcResponse::Presented {
        text: mid_raw,
        notice: mid_notice,
        ..
    } = client.handle_ipc(IpcRequest::LogSliceRaw {
        handle: handle.as_str().to_owned(),
        start: 8100,
        end: 8100,
    })?
    else {
        return Err("expected Presented from LogSliceRaw".into());
    };
    assert_eq!(mid_notice, None);
    assert!(mid_raw.contains("E2E_NEEDLE_1"));

    // Wide LogSliceRaw on complete >1 MiB archive enforces 512 KiB response limit cleanly.
    let IpcResponse::Presented {
        text: wide_raw,
        notice: wide_notice,
        ..
    } = client.handle_ipc(IpcRequest::LogSliceRaw {
        handle: handle.as_str().to_owned(),
        start: 1,
        end: total_lines,
    })?
    else {
        return Err("expected Presented from wide LogSliceRaw".into());
    };
    assert!(wide_raw.len() <= 512 * 1024);
    assert!(!wide_raw.contains("[broxy log truncated:"));
    assert!(
        wide_notice.as_deref().is_some_and(|n| {
            n.contains("response limit ")
                && n.contains(&format!("archive complete 1..={total_lines}"))
        }),
        "expected response limit + archive complete notice: {wide_notice:?}"
    );

    // LogTriage returns valid broxy.triage.v2 with exact total_lines.
    let IpcResponse::Text { text: triage } = client.handle_ipc(IpcRequest::LogTriage {
        handle: handle.as_str().to_owned(),
    })?
    else {
        return Err("expected Text from LogTriage".into());
    };
    let doc: serde_json::Value = serde_json::from_str(&triage)?;
    assert_eq!(doc["total_lines"], total_lines);

    // 2) CaptureFinish(mode: Triage) preserves CLI-compatible `"truncated": true` on first answer
    //    while stored BlockLog still searches middle losslessly!
    let cap_triage = send_chunks(&client, &payload, 256 * 1024)?;
    let IpcResponse::Presented {
        text: triage_first,
        log_ref: triage_ref,
        ..
    } = client.handle_ipc(IpcRequest::CaptureFinish(CaptureFinish {
        capture_id: cap_triage,
        termination: IpcTermination::Success,
        spin: None,
        mode: ReportMode::Triage,
        store_log: true,
    }))?
    else {
        return Err("expected Presented".into());
    };
    let triage_doc: serde_json::Value = serde_json::from_str(&triage_first)?;
    assert_eq!(triage_doc["truncated"], true);
    let triage_handle = triage_ref.ok_or("expected log_ref for triage")?;
    let IpcResponse::Presented {
        text: mid_after_triage,
        notice: mid_after_notice,
        ..
    } = client.handle_ipc(IpcRequest::LogView {
        handle: triage_handle.as_str().to_owned(),
        view: LogView::Grep {
            pattern: "E2E_NEEDLE_2".to_owned(),
            max_matches: 5,
            from: NonZeroUsize::MIN,
            context: Context::try_from(0)?,
            output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
        },
    })?
    else {
        return Err("expected Presented".into());
    };
    assert_eq!(mid_after_notice, None);
    assert!(mid_after_triage.starts_with("9900: "));

    // 3) ~900 KiB incompressible lowercase word tuples overflow 512 KiB RAM without triggering
    //    secret-scanner entropy rules and honestly disclose incompleteness.
    let mut rng = 0x5555_aaaa_1234_9876u64;
    let mut noise = String::with_capacity(920 * 1024);
    while noise.len() < 900 * 1024 {
        for word_idx in 0..16 {
            if word_idx > 0 {
                noise.push(' ');
            }
            for _ in 0..4 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let offset = u8::try_from(rng % 26).unwrap_or(0);
                noise.push(char::from(b'a' + offset));
            }
        }
        noise.push('\n');
    }
    noise.push_str("NOISE_TAIL_KEY\n");

    let cap_noise = send_chunks(&client, &noise, 256 * 1024)?;
    let IpcResponse::Presented {
        log_ref: noise_ref, ..
    } = client.handle_ipc(IpcRequest::CaptureFinish(CaptureFinish {
        capture_id: cap_noise,
        termination: IpcTermination::Success,
        spin: None,
        mode: ReportMode::Agent,
        store_log: true,
    }))?
    else {
        return Err("expected Presented".into());
    };
    let noise_handle = noise_ref.ok_or("expected log_ref for noise")?;
    let IpcResponse::Presented {
        text: noise_grep,
        notice: noise_notice,
        ..
    } = client.handle_ipc(IpcRequest::LogView {
        handle: noise_handle.as_str().to_owned(),
        view: LogView::Grep {
            pattern: "NOISE_TAIL_KEY".to_owned(),
            max_matches: 5,
            from: NonZeroUsize::MIN,
            context: Context::try_from(0)?,
            output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
        },
    })?
    else {
        return Err("expected Presented".into());
    };
    assert!(noise_grep.contains("NOISE_TAIL_KEY"));
    assert!(
        noise_notice
            .as_deref()
            .is_some_and(|n| n.contains("capture incomplete: searched retained lines only")),
        "incompressible overflow must disclose incompleteness: {noise_notice:?}"
    );

    daemon.shutdown();
    Ok(())
}
