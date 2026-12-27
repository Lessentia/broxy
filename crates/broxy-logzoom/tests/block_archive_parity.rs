//! Integration, parity, and adversarial tests for compressed block-RAM capture (`CaptureArchive`)
//! and `BlockLog`-backed `LogStore` queries (`grep`, `slice`, `slice_raw`, `view_at`, `facts_at`, `triage_at`).

use std::error::Error;
use std::num::NonZeroUsize;

use broxy_logzoom::{
    BlockLog, ByteBudget, CaptureArchive, Context, ExitOutcome, FactKey, FactQuery, LineRange,
    LogStore, LogStoreConfig, LogView, LogZoomError, MAX_ARCHIVE_RAW_BYTES,
    MAX_SLICE_RESPONSE_BYTES, RedactedTranscript, ReportMode, TranscriptCapture, ViewFormat,
    domain::archive::lz::{compress_block, decompress_block_into},
    domain::window::{CAPTURE_BYTES, LineMap},
    parse_numbered_slice,
};
use broxy_vault::{RefHandle, RefKind};

type TestResult = Result<(), Box<dyn Error>>;

fn log_handle(hex: &str) -> Result<RefHandle, Box<dyn Error>> {
    Ok(RefHandle::build(RefKind::Log, hex, b"log")?)
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn pseudo_random_ascii_line(seed: &mut u64, width: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut line = String::with_capacity(width + 1);
    for _ in 0..width {
        let idx = usize::try_from(xorshift64(seed) & 63).unwrap_or(0);
        if let Some(&b) = ALPHABET.get(idx) {
            line.push(char::from(b));
        }
    }
    line.push('\n');
    line
}

fn store_archived(
    store: &mut LogStore,
    handle: RefHandle,
    text: &str,
    chunk_size: usize,
    mode: ReportMode,
    now_ms: u64,
) -> Result<(broxy_logzoom::CapturedArchive, broxy_logzoom::StoredReport), Box<dyn Error>> {
    let mut archive = CaptureArchive::new();
    let mut pos = 0usize;
    while pos < text.len() {
        let mut end = (pos + chunk_size).min(text.len());
        while end < text.len() && !text.is_char_boundary(end) {
            end += 1;
        }
        if let Some(slice) = text.get(pos..end) {
            archive.push(slice);
        }
        pos = end;
    }
    let captured = archive.finish();
    let excerpt_map = LineMap::new(captured.excerpt_jumps.clone(), captured.excerpt.lines().count())?;
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(captured.excerpt.clone()),
        outcome: ExitOutcome::Success,
        truncated: captured.truncated,
    };
    let report = transcript.report_archived_stored(
        captured.block_log.clone(),
        excerpt_map,
        0,
        (store, handle, now_ms),
        mode,
    );
    Ok((captured, report))
}

#[test]
fn lz_codec_roundtrip_and_adversarial_rejection() -> TestResult {
    // 1) Empty and short blocks (< 16 bytes) are kept raw; empty decompresses cleanly to 0 bytes.
    assert!(compress_block(b"").is_none());
    assert!(compress_block(b"x").is_none());
    assert!(compress_block(b"0123456789abcde").is_none());
    let mut out = vec![1, 2, 3];
    decompress_block_into(b"", 0, &mut out)?;
    assert!(out.is_empty());

    // 2) Position-0 sentinel correctness (match back to byte 0 must work and never collide with EMPTY_SLOT).
    let pos0_payload = format!("ABCD1234{}", "ABCD1234".repeat(40));
    let comp_pos0 = compress_block(pos0_payload.as_bytes()).ok_or("expected pos0 compression")?;
    decompress_block_into(&comp_pos0, pos0_payload.len(), &mut out)?;
    assert_eq!(out.as_slice(), pos0_payload.as_bytes());

    // 3) Overlapping RLE patterns (offset=1, offset=3) and >300-byte match & literal varints.
    let mut long_lit_then_match = Vec::with_capacity(1200);
    let mut rng = 0x1234_5678_9abc_def1u64;
    for _ in 0..320 {
        let byte = u8::try_from((xorshift64(&mut rng) % 94) + 33).unwrap_or(b'A');
        long_lit_then_match.push(byte);
    }
    long_lit_then_match.extend_from_slice(&b"REPEAT_PATTERN_0123456789".repeat(30));

    let samples: Vec<(&str, Vec<u8>)> = vec![
        ("rle_offset_1", vec![b'a'; 2000]),
        ("rle_offset_3", b"abc".repeat(1000)),
        ("long_lit_and_match", long_lit_then_match),
        (
            "kv_32k",
            "ts=2026-01-01T00:00:00Z level=INFO svc=worker status=ok latency_ms=12\n"
                .repeat(470)
                .into_bytes(),
        ),
        (
            "json_32k",
            r#"{"service":"edge","method":"GET","status":200,"ok":true,"region":"eu-west"}"#
                .repeat(400)
                .into_bytes(),
        ),
        (
            "cyrillic_utf8_32k",
            "уровень=ОШИБКА сервис=хранилище ключ=значение_повторяемое состояние=готово\n"
                .repeat(240)
                .into_bytes(),
        ),
    ];
    for (label, raw) in samples {
        let compressed = compress_block(&raw)
            .ok_or_else(|| format!("expected compression for {label}"))?;
        assert!(
            compressed.len() + 16 < raw.len(),
            "{label} failed minimum savings"
        );
        decompress_block_into(&compressed, raw.len(), &mut out)?;
        assert_eq!(out, raw, "roundtrip mismatch for {label}");
    }

    // 4) Incompressible 32 KiB pseudo-random block returns None (remains Raw).
    let mut seed = 0xfeed_face_cafe_beefu64;
    let mut noise = String::with_capacity(32 * 1024);
    while noise.len() < 32 * 1024 {
        noise.push_str(&pseudo_random_ascii_line(&mut seed, 63));
    }
    assert!(compress_block(noise.as_bytes()).is_none());

    // 5) Corrupted inputs MUST return Err without panicking.
    let corrupted: &[(&str, &[u8], usize)] = &[
        ("offset_zero", &[0x10, b'a', 0x00, 0x00], 5),
        ("offset_past_out", &[0x10, b'a', 0x05, 0x00], 5),
        ("output_overflow_lit", &[0x40, b'a', b'b', b'c', b'd'], 2),
        ("output_overflow_match", &[0x15, b'a', 0x01, 0x00], 4),
        ("truncated_literals", &[0x50, b'a', b'b'], 5),
        ("truncated_offset", &[0x10, b'a', 0x01], 5),
        ("truncated_lit_varint", &[0xF0, 0xFF], 300),
        ("truncated_match_varint", &[0x1F, b'a', 0x01, 0x00, 0xFF], 300),
        ("trailing_nonzero_match_nib", &[0x11, b'a'], 1),
        ("length_mismatch_short", &[0x20, b'a', b'b'], 3),
        ("empty_expects_nonzero", &[], 1),
    ];
    for &(label, bytes, expected) in corrupted {
        assert!(
            decompress_block_into(bytes, expected, &mut out).is_err(),
            "corrupted case {label} must fail"
        );
    }
    Ok(())
}

#[test]
fn homogeneous_middle_lossless_recovery_across_formats() -> TestResult {
    let percents = [3usize, 25, 40, 50, 65, 80, 97];
    let formats: [(&str, usize); 4] = [
        ("kv", 16_000),
        ("error", 16_000),
        ("json", 16_000),
        ("csv", 36_000),
    ];

    for (fmt_idx, (fmt_name, total_lines)) in formats.into_iter().enumerate() {
        let mut needles: Vec<(usize, String)> = Vec::new();
        let mut payload = String::with_capacity(total_lines * 75);
        for line_no in 1..=total_lines {
            let marker = percents
                .iter()
                .position(|&p| (total_lines * p) / 100 == line_no)
                .map(|idx| format!("NEEDLE_{fmt_name}_{idx:02}_ROW_{line_no}"));
            let row = match (fmt_name, &marker) {
                ("kv", Some(m)) => format!(
                    "ts=2026-01-01T00:00:00Z svc=worker shard=04 id={m} status=ok latency_ms=11\n"
                ),
                ("kv", None) => format!(
                    "ts=2026-01-01T00:00:00Z svc=worker shard=04 id=row_{line_no:05} status=ok latency_ms=11\n"
                ),
                ("error", Some(m)) => format!(
                    "ERROR module=storage code=E_TIMEOUT key={m} retry=false message=upstream_timeout\n"
                ),
                ("error", None) => format!(
                    "ERROR module=storage code=E_TIMEOUT key=item_{line_no:05} retry=false message=upstream_timeout\n"
                ),
                ("json", Some(m)) => format!(
                    "{{\"event\":\"record\",\"service\":\"ingest\",\"id\":\"{m}\",\"status\":\"ok\",\"ms\":7}}\n"
                ),
                ("json", None) => format!(
                    "{{\"event\":\"record\",\"service\":\"ingest\",\"id\":\"rec_{line_no:05}\",\"status\":\"ok\",\"ms\":7}}\n"
                ),
                (_, Some(m)) => format!(
                    "2026-01-01,worker-east,batch-01,{m},200,ok,standard_payload_column_text\n"
                ),
                (_, None) => format!(
                    "2026-01-01,worker-east,batch-01,seq_{line_no:05},200,ok,standard_payload_column_text\n"
                ),
            };
            if let Some(m) = marker {
                needles.push((line_no, m));
            }
            payload.push_str(&row);
        }
        assert!(
            payload.len() > 1024 * 1024,
            "{fmt_name} payload should exceed 1 MiB, got {}",
            payload.len()
        );

        let mut store = LogStore::new();
        let handle = log_handle(&format!("aabbccdd000000{fmt_idx:02}"))?;
        let (captured, report) =
            store_archived(&mut store, handle.clone(), &payload, 37_000, ReportMode::Agent, 10)?;

        assert!(
            captured.block_log.ram_bytes() <= CAPTURE_BYTES,
            "{fmt_name} ram={} exceeded CAPTURE_BYTES",
            captured.block_log.ram_bytes()
        );
        assert!(!captured.truncated, "{fmt_name} must be lossless");
        assert!(!captured.block_log.is_truncated(), "{fmt_name} block_log truncated");
        assert_eq!(captured.block_log.line_count(), total_lines);
        assert_eq!(report.log_ref.as_ref(), Some(&handle));
        assert!(
            !report.text.contains("capture truncated"),
            "{fmt_name} falsely claimed capture truncated: {}",
            report.text
        );
        assert!(
            report.text.contains("summary excerpt (full archive retained)"),
            "{fmt_name} missing honest full-archive excerpt note: {}",
            report.text
        );

        // 100% recovery of all needles (including 40%, 50%, 65% middle) with exact line numbers.
        for &(expected_line, ref needle) in &needles {
            let page = store.view_at(
                handle.as_str(),
                LogView::Grep {
                    pattern: needle.clone(),
                    max_matches: 10,
                    from: NonZeroUsize::MIN,
                    context: Context::try_from(0)?,
                    output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
                },
                20,
            )?;
            assert_eq!(
                page.truncation_notice, None,
                "{fmt_name} unexpected truncation notice on {needle}"
            );
            assert!(
                page.text.starts_with(&format!("{expected_line}: "))
                    && page.text.contains(needle),
                "{fmt_name} wrong grep page for {needle}: {}",
                page.text
            );
        }

        // Negative control: absent key proves absence on Extent::Complete (0 matches, no notice).
        let absent = store.view_at(
            handle.as_str(),
            LogView::Grep {
                pattern: "ABSENT_NEGATIVE_CONTROL_KEY_999999".to_owned(),
                max_matches: 10,
                from: NonZeroUsize::MIN,
                context: Context::try_from(0)?,
                output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
            },
            20,
        )?;
        assert!(absent.text.is_empty());
        assert_eq!(absent.truncation_notice, None);

        // Direct slice, slice_raw, and facts_at on middle rows (40% and 65%) are exact.
        for (mid_line, needle) in [&needles[2], &needles[4]] {
            let line = *mid_line;
            let raw = store.slice_raw_at(handle.as_str(), line, line, 20)?;
            assert_eq!(raw.truncation_notice, None);
            assert!(raw.text.contains(needle.as_str()), "{fmt_name} slice_raw missed {needle}");
            let numbered = store.slice_at(handle.as_str(), line, line, 20)?;
            assert_eq!(numbered, format!("{line}: {}", raw.text));

            let query = FactQuery::try_new(
                FactKey::try_from(needle.as_str())?,
                Vec::new(),
                None,
                None,
                None,
                None,
            )?;
            let facts = store.facts_at(handle.as_str(), &query, 20)?;
            assert_eq!(facts.truncation_notice, None, "{fmt_name} unexpected facts notice");
            assert!(
                facts.text.contains(needle.as_str()),
                "{fmt_name} facts missed {needle}: {}",
                facts.text
            );
        }

        // triage_at works on BlockLog-backed entries and reports exact total_lines.
        let triage_json = store.triage_at(handle.as_str(), 20)?;
        let doc: serde_json::Value = serde_json::from_str(&triage_json)?;
        assert_eq!(doc["schema"], "broxy.triage.v2");
        assert_eq!(doc["total_lines"], total_lines);
    }
    Ok(())
}

#[test]
fn block_search_matches_plain_store_across_32k_boundaries_and_gaps() -> TestResult {
    // Craft a ~110 KiB log with multiline patterns crossing 32 KiB block boundaries.
    let mut text = String::from("FIRST_LINE_ANCHOR\n");
    let mut filler_idx = 0usize;
    while text.len() < 32 * 1024 - 16 {
        filler_idx += 1;
        text.push_str(&format!("filler row={filler_idx:05} status=ok payload=same\n"));
    }
    // Cross the first 32 KiB block boundary with `a\nb` and `x BEGIN\nEND`.
    text.push_str("a\nb\nx BEGIN\nEND\n\n");
    while text.len() < 70 * 1024 {
        filler_idx += 1;
        text.push_str(&format!("filler row={filler_idx:05} status=ok payload=same\n"));
    }
    text.push_str("row_42_tag ERR_ALPHA\nLAST_LINE_ANCHOR\n");

    let mut plain_store = LogStore::new();
    let mut block_store = LogStore::new();
    let plain_h = log_handle("1111111111111111")?;
    let block_h = log_handle("2222222222222222")?;

    let plain_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(text.clone()),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    plain_tx.report_partial_stored(
        LineMap::default(),
        0,
        Some((&mut plain_store, plain_h.clone(), 1)),
        ReportMode::Plain,
    );
    let (captured, _) = store_archived(
        &mut block_store,
        block_h.clone(),
        &text,
        4096,
        ReportMode::Plain,
        1,
    )?;
    assert!(captured.block_log.block_count() >= 3);
    assert!(!captured.truncated);

    let patterns = [
        "ERR_ALPHA",
        r"row_[0-9]+_tag|ERR_[A-Z]+",
        r"a\nb|b",
        r"x|BEGIN\nEND",
        r"(?s)FIRST_LINE_ANCHOR.*LAST_LINE_ANCHOR",
        r"^FIRST_LINE_ANCHOR",
        r"LAST_LINE_ANCHOR$",
        r"(?m)^$",
        r"(?m)^a\nb$",
    ];
    for pat in patterns {
        let plain_hits = plain_store.grep_at(plain_h.as_str(), pat, 50, 2)?;
        let block_hits = block_store.grep_at(block_h.as_str(), pat, 50, 2)?;
        assert_eq!(block_hits, plain_hits, "grep parity failed for pattern={pat}");

        for output in [
            ViewFormat::Raw,
            ViewFormat::Numbered(ByteBudget::try_from(4096)?),
        ] {
            let view = LogView::Grep {
                pattern: pat.to_owned(),
                max_matches: 10,
                from: NonZeroUsize::MIN,
                context: Context::try_from(2)?,
                output,
            };
            let plain_page = plain_store.view_at(plain_h.as_str(), view.clone(), 2)?;
            let block_page = block_store.view_at(block_h.as_str(), view, 2)?;
            assert_eq!(block_page.text, plain_page.text, "view text mismatch for {pat}");
            assert_eq!(
                block_page.truncation_notice.is_some(),
                plain_page.truncation_notice.is_some(),
                "view notice mismatch for {pat}"
            );
        }
    }

    // Invalid regex must reject without echoing the secret pattern, even on an empty BlockLog.
    let mut empty_store = LogStore::new();
    let empty_h = log_handle("3333333333333333")?;
    store_archived(&mut empty_store, empty_h.clone(), "", 1024, ReportMode::Plain, 1)?;
    for (label, store, handle) in [
        ("nonempty", &mut block_store, &block_h),
        ("empty", &mut empty_store, &empty_h),
    ] {
        let err = store.grep_at(handle.as_str(), "PRIVATE_SECRET_MARKER[", 10, 2);
        match err {
            Err(LogZoomError::InvalidPattern(msg)) => {
                assert!(!msg.contains("PRIVATE_SECRET_MARKER"), "{label} echoed pattern: {msg}");
            }
            other => return Err(format!("{label}: expected InvalidPattern, got {other:?}").into()),
        }
    }

    // Slice with identical-line folding parity across a 32 KiB block boundary.
    let same_lines = "identical line body\n".repeat(2500);
    let mut p_same = LogStore::new();
    let mut b_same = LogStore::new();
    let ph = log_handle("4444444444444444")?;
    let bh = log_handle("5555555555555555")?;
    RedactedTranscript {
        capture: TranscriptCapture::Combined(same_lines.clone()),
        outcome: ExitOutcome::Success,
        truncated: false,
    }
    .report_partial_stored(LineMap::default(), 0, Some((&mut p_same, ph.clone(), 1)), ReportMode::Plain);
    store_archived(&mut b_same, bh.clone(), &same_lines, 4096, ReportMode::Plain, 1)?;
    let slice_view = LogView::Slice {
        lines: LineRange::try_from((1, 2500))?,
        budget: ByteBudget::try_from(4096)?,
    };
    assert_eq!(
        b_same.view_at(bh.as_str(), slice_view.clone(), 2)?,
        p_same.view_at(ph.as_str(), slice_view, 2)?
    );

    // Gap barrier parity: `^BEGIN_SEG` only matches first segment, `(?s)BEGIN_SEG.*END_SEG` never swallows across gap.
    let mut gap_arch = CaptureArchive::with_caps(4096, 64 * 1024);
    let mut seed = 0x1357_2468_aaaa_5555u64;
    gap_arch.push("BEGIN_SEG a\nEND_SEG\n");
    for _ in 0..160 {
        gap_arch.push(&pseudo_random_ascii_line(&mut seed, 60));
    }
    gap_arch.push("BEGIN_SEG b\nEND_SEG\n");
    let cap_gap = gap_arch.finish();
    assert!(cap_gap.truncated && !cap_gap.block_log.jumps().is_empty());
    let mut gap_store = LogStore::new();
    let gh = log_handle("6666666666666666")?;
    let gap_map = LineMap::new(cap_gap.excerpt_jumps.clone(), cap_gap.excerpt.lines().count())?;
    RedactedTranscript {
        capture: TranscriptCapture::Combined(cap_gap.excerpt),
        outcome: ExitOutcome::Success,
        truncated: true,
    }
    .report_archived_stored(cap_gap.block_log, gap_map, 0, (&mut gap_store, gh.clone(), 1), ReportMode::Plain);

    let anchored = gap_store.grep_at(gh.as_str(), "^BEGIN_SEG", 10, 2)?;
    assert_eq!(anchored.len(), 1);
    assert_eq!(anchored[0].line_number, 1);
    assert_eq!(anchored[0].text, "BEGIN_SEG a");
    let greedy = gap_store.grep_at(gh.as_str(), "(?s)BEGIN_SEG.*END_SEG", 10, 2)?;
    assert_eq!(greedy.len(), 2);
    assert_eq!(greedy[0].text, "BEGIN_SEG a");
    assert_eq!(greedy[1].text, "BEGIN_SEG b");
    assert!(gap_store.grep_at(gh.as_str(), r"END_SEG\nBEGIN_SEG", 10, 2)?.is_empty());
    Ok(())
}

#[test]
fn honest_overflow_incompressible_zipbomb_clipped_and_store_budget() -> TestResult {
    // 1) 1 MiB incompressible pseudo-random lines -> ram_bytes <= 512 KiB, truncated == true,
    //    HEAD & TAIL retained, valid LineMap, honest grep & slice truncation notices.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise = String::with_capacity(1024 * 1024 + 512);
    noise.push_str("HEAD_SENTINEL_LINE\n");
    let mut total_lines = 1usize;
    while noise.len() < 1024 * 1024 {
        noise.push_str(&pseudo_random_ascii_line(&mut seed, 78));
        total_lines += 1;
    }
    noise.push_str("TAIL_SENTINEL_LINE\n");
    total_lines += 1;

    let mut store = LogStore::new();
    let h_noise = log_handle("aaaa1111bbbb2222")?;
    let (cap_noise, _) =
        store_archived(&mut store, h_noise.clone(), &noise, 32 * 1024, ReportMode::Agent, 10)?;

    assert!(cap_noise.block_log.ram_bytes() <= CAPTURE_BYTES);
    assert!(cap_noise.truncated);
    assert!(cap_noise.block_log.is_truncated());
    let jumps = cap_noise.block_log.jumps();
    assert!(!jumps.is_empty());
    assert!(jumps.len() <= 513);
    assert!(LineMap::new(jumps, cap_noise.block_log.line_count()).is_ok());

    let head_slice = store.slice_raw_at(h_noise.as_str(), 1, 1, 20)?;
    assert_eq!(head_slice.text, "HEAD_SENTINEL_LINE\n");
    let tail_slice = store.slice_raw_at(h_noise.as_str(), total_lines, total_lines, 20)?;
    assert_eq!(tail_slice.text, "TAIL_SENTINEL_LINE\n");

    let grep_page = store.view_at(
        h_noise.as_str(),
        LogView::Grep {
            pattern: "TAIL_SENTINEL_LINE".to_owned(),
            max_matches: 5,
            from: NonZeroUsize::MIN,
            context: Context::try_from(0)?,
            output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
        },
        20,
    )?;
    assert!(grep_page.text.contains("TAIL_SENTINEL_LINE"));
    assert!(
        grep_page
            .truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("capture incomplete: searched retained lines only")),
        "missing honest grep notice: {:?}",
        grep_page.truncation_notice
    );

    let mid = total_lines / 2;
    let mid_slice = store.slice_at(h_noise.as_str(), mid, mid, 20)?;
    assert!(
        mid_slice.contains("[broxy log truncated: retained lines "),
        "evicted middle slice must disclose truncation: {mid_slice}"
    );

    // 2) > 8 MiB ultra-compressible stream (zip-bomb protection) caps raw_bytes <= 8 MiB and sets truncated.
    let mut zip_archive = CaptureArchive::new();
    let chunk = "k=v a=1 b=2 c=3 d=4 e=5 f=6 g=7 h=8 i=9 j=0\n".repeat(1024);
    for _ in 0..210 {
        zip_archive.push(&chunk);
    }
    let cap_zip = zip_archive.finish();
    assert!(cap_zip.block_log.raw_bytes() <= MAX_ARCHIVE_RAW_BYTES);
    assert!(cap_zip.block_log.ram_bytes() <= CAPTURE_BYTES);
    assert!(cap_zip.truncated);
    assert!(cap_zip.block_log.is_truncated());

    // 3) Single > 16 KiB line triggers clipping and marks truncated == true.
    let mut clip_archive = CaptureArchive::new();
    let long_utf8 = format!("head {} tail\n", "ж".repeat(10_000));
    clip_archive.push(&long_utf8);
    let cap_clip = clip_archive.finish();
    assert!(cap_clip.truncated);
    assert!(cap_clip.excerpt.contains("[line clipped]"));

    // 4) Tiny LogStoreConfig::max_total_bytes (4 KiB) never exceeds budget and discloses truncation.
    let mut tiny_store = LogStore::with_config(LogStoreConfig {
        max_total_bytes: 4096,
        ..LogStoreConfig::default()
    });
    let h_tiny = log_handle("cccc3333dddd4444")?;
    let payload = "key=value repeating line for tiny store budget test\n".repeat(12_000);
    store_archived(&mut tiny_store, h_tiny.clone(), &payload, 8192, ReportMode::Plain, 10)?;
    assert!(
        tiny_store.total_bytes() <= 4096,
        "tiny store exceeded budget: {}",
        tiny_store.total_bytes()
    );
    let tiny_grep = tiny_store.view_at(
        h_tiny.as_str(),
        LogView::Grep {
            pattern: "key=value".to_owned(),
            max_matches: 1,
            from: NonZeroUsize::MIN,
            context: Context::try_from(0)?,
            output: ViewFormat::Numbered(ByteBudget::try_from(512)?),
        },
        15,
    )?;
    assert!(
        tiny_grep
            .truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("capture incomplete")),
        "tiny store fallback must disclose incompleteness: {:?}",
        tiny_grep.truncation_notice
    );

    // 5) Zero-Trace / TTL expiry & clear drop all BlockLog bytes, capacity, and sensitive text.
    let mut ttl_store = LogStore::with_config(LogStoreConfig {
        ttl_ms: 1000,
        ..LogStoreConfig::default()
    });
    let h_ttl = log_handle("eeee5555ffff6666")?;
    let canary_payload = format!("SENSITIVE_CANARY_PAYLOAD\n{payload}");
    store_archived(&mut ttl_store, h_ttl.clone(), &canary_payload, 16 * 1024, ReportMode::Agent, 500)?;
    assert!(ttl_store.total_bytes() > 0);
    assert!(ttl_store.total_capacity_bytes() >= ttl_store.total_bytes());
    assert_eq!(ttl_store.evict_expired(1500), 1);
    assert!(ttl_store.is_empty());
    assert!(!ttl_store.contains_handle(&h_ttl));
    assert_eq!(ttl_store.total_bytes(), 0);
    assert_eq!(ttl_store.total_capacity_bytes(), 0);
    assert!(matches!(
        ttl_store.grep_at(h_ttl.as_str(), "SENSITIVE_CANARY_PAYLOAD", 10, 1500),
        Err(LogZoomError::NotFound(_))
    ));
    assert!(matches!(
        ttl_store.slice_at(h_ttl.as_str(), 1, 1, 1500),
        Err(LogZoomError::NotFound(_))
    ));

    store_archived(&mut ttl_store, h_ttl.clone(), &canary_payload, 16 * 1024, ReportMode::Agent, 2000)?;
    assert_eq!(ttl_store.clear(), 1);
    assert!(!ttl_store.contains_handle(&h_ttl));
    assert_eq!(ttl_store.total_bytes(), 0);
    assert_eq!(ttl_store.total_capacity_bytes(), 0);
    assert!(matches!(
        ttl_store.grep_at(h_ttl.as_str(), "SENSITIVE_CANARY_PAYLOAD", 10, 2001),
        Err(LogZoomError::NotFound(_))
    ));
    Ok(())
}

#[test]
fn block_log_rejects_invalid_coordinates_and_excess_gaps() -> TestResult {
    // 514 transcript gaps MUST fail explicitly with "too many transcript gaps".
    let gaps_514: Vec<(usize, String)> = (0..514)
        .map(|i| (2 + i * 2, format!("seg_{i}\n")))
        .collect();
    let err_514 = BlockLog::try_build_from_segments(gaps_514, 2000, true);
    assert_eq!(err_514.unwrap_err(), "too many transcript gaps");

    // Nearest valid boundary: 513 gaps succeeds with validated LineMap.
    let gaps_513: Vec<(usize, String)> = (0..513)
        .map(|i| (2 + i * 2, format!("seg_{i}\n")))
        .collect();
    let ok_513 = BlockLog::try_build_from_segments(gaps_513, 2000, true)
        .map_err(|e| format!("expected 513 gaps to succeed: {e}"))?;
    assert_eq!(ok_513.jumps().len(), 513);
    assert_eq!(ok_513.line_count(), 513);

    // Non-monotonic, overlapping, zero-based, empty, and overflowing coordinates MUST fail.
    let invalid_cases: [(&str, Vec<(usize, String)>); 6] = [
        ("overlapping", vec![(1, "a\nb\n".into()), (2, "c\n".into())]),
        ("duplicate_start", vec![(1, "a\n".into()), (1, "b\n".into())]),
        ("non_monotonic", vec![(10, "a\n".into()), (5, "b\n".into())]),
        ("zero_based", vec![(0, "a\n".into())]),
        ("empty_segment", vec![(1, String::new())]),
        ("overflow_end", vec![(usize::MAX, "a\nb\n".into())]),
    ];
    for (label, segs) in invalid_cases {
        let err = BlockLog::try_build_from_segments(segs, 100, true);
        assert_eq!(
            err.unwrap_err(),
            "invalid transcript coordinates",
            "case={label}"
        );
    }
    Ok(())
}

#[test]
fn heavy_eviction_over_600_blocks_bounds_gaps_and_preserves_exact_line_coordinates() -> TestResult {
    // Force > 650 blocks through a small 8 KiB RAM cap (block_target = 2 KiB) with alternating
    // error and ordinary rows so eviction exercises head/tail protection and gap capping.
    let ram_cap = 8 * 1024;
    let mut archive = CaptureArchive::with_caps(ram_cap, 2 * 1024 * 1024);
    let mut seed = 0xfeed_babe_1234_5678u64;
    let total_lines = 19_000usize;
    for line_no in 1..=total_lines {
        let noise = pseudo_random_ascii_line(&mut seed, 56);
        let row = if line_no.is_multiple_of(29) {
            format!("ERROR ORIG_ROW={line_no:06} code=E_GAP {noise}")
        } else {
            format!("ORIG_ROW={line_no:06} {noise}")
        };
        archive.push(&row);
    }
    let captured = archive.finish();

    assert!(captured.truncated);
    assert!(captured.block_log.is_truncated());
    assert!(
        captured.block_log.ram_bytes() <= ram_cap,
        "ram={} exceeded cap={ram_cap}",
        captured.block_log.ram_bytes()
    );
    let jumps = captured.block_log.jumps();
    assert!(!jumps.is_empty(), "expected evictions to create gaps");
    assert!(jumps.len() <= 513, "jumps={} exceeded 513", jumps.len());
    assert!(LineMap::new(jumps, captured.block_log.line_count()).is_ok());

    let excerpt_map = LineMap::new(
        captured.excerpt_jumps.clone(),
        captured.excerpt.lines().count(),
    )?;
    let mut store = LogStore::new();
    let handle = log_handle("777788889999aaaa")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(captured.excerpt),
        outcome: ExitOutcome::Success,
        truncated: captured.truncated,
    };
    let report = tx.report_archived_stored(
        captured.block_log.clone(),
        excerpt_map,
        0,
        (&mut store, handle.clone(), 10),
        ReportMode::Agent,
    );
    assert_eq!(report.log_ref.as_ref(), Some(&handle));

    // Every retained row returned by grep MUST carry its exact original 1-based line number.
    let hits = store.grep_at(handle.as_str(), "ORIG_ROW=", 50_000, 20)?;
    assert_eq!(hits.len(), captured.block_log.line_count());
    assert!(!hits.is_empty());
    let mut retained_set = std::collections::HashSet::with_capacity(hits.len());
    for hit in &hits {
        let tag = hit
            .text
            .split("ORIG_ROW=")
            .nth(1)
            .and_then(|s| s.get(..6))
            .ok_or_else(|| format!("missing ORIG_ROW tag in: {}", hit.text))?;
        let expected_row: usize = tag.parse()?;
        assert_eq!(
            hit.line_number, expected_row,
            "grep coordinate drift on {}",
            hit.text
        );
        retained_set.insert(hit.line_number);
    }

    // Spot-check slice on first, middle-retained, and last retained rows.
    for sample_idx in [0, hits.len() / 2, hits.len() - 1] {
        let line_no = hits[sample_idx].line_number;
        let sliced = store.slice_at(handle.as_str(), line_no, line_no, 20)?;
        assert_eq!(
            sliced,
            format!("{line_no}: {}\n", hits[sample_idx].text),
            "slice mismatch at line {line_no}"
        );
    }

    // Evicted middle line MUST disclose `[broxy log truncated: ...]`, and LogView::Grep MUST
    // disclose `capture incomplete: searched retained lines only`.
    let missing_line = (1..=total_lines)
        .find(|n| !retained_set.contains(n))
        .ok_or("expected at least one evicted line")?;
    let missing_slice = store.slice_at(handle.as_str(), missing_line, missing_line, 20)?;
    assert!(
        missing_slice.contains("[broxy log truncated: retained lines "),
        "evicted line {missing_line} missing truncation notice: {missing_slice}"
    );
    let view_grep = store.view_at(
        handle.as_str(),
        LogView::Grep {
            pattern: "ORIG_ROW=".to_owned(),
            max_matches: 3,
            from: NonZeroUsize::MIN,
            context: Context::try_from(0)?,
            output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
        },
        20,
    )?;
    assert!(
        view_grep
            .truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("capture incomplete: searched retained lines only")),
        "missing grep incompleteness notice: {:?}",
        view_grep.truncation_notice
    );

    // triage_at must succeed without fallback and report truncated == true.
    let triage_json = store.triage_at(handle.as_str(), 20)?;
    let triage_doc: serde_json::Value = serde_json::from_str(&triage_json)?;
    assert_eq!(triage_doc["truncated"], true);
    Ok(())
}

#[test]
fn slice_response_byte_limit_distinguishes_complete_archive_from_evicted_archive() -> TestResult {
    // 1) Complete >1.4 MiB BlockLog: excerpt has gaps, archive is complete.
    let total_lines = 20_000usize;
    let mut payload = String::with_capacity(total_lines * 80);
    for line_no in 1..=total_lines {
        payload.push_str(&format!(
            "line={line_no:05} status=ok service=worker payload=repeatable_text_for_compression\n"
        ));
    }
    assert!(payload.len() > 1024 * 1024);

    let mut store = LogStore::new();
    let h_complete = log_handle("9999000011112222")?;
    let (captured, report) =
        store_archived(&mut store, h_complete.clone(), &payload, 32 * 1024, ReportMode::Agent, 10)?;
    assert!(!captured.truncated && !captured.block_log.is_truncated());
    assert!(!captured.excerpt_jumps.is_empty());
    assert!(
        report.text.contains("summary excerpt (full archive retained)")
            && !report.text.contains("capture truncated"),
        "unexpected complete archive report: {}",
        report.text
    );

    // Full raw pagination via `next` reconstructs the entire >1.4 MiB payload with 0 gaps/dupes.
    let mut reconstructed = String::with_capacity(payload.len());
    let mut cursor = 1usize;
    let mut pages = 0usize;
    loop {
        let page = store.slice_raw_at(h_complete.as_str(), cursor, total_lines, 20)?;
        assert!(page.text.len() <= MAX_SLICE_RESPONSE_BYTES);
        assert!(!page.text.contains("[broxy log truncated:"));
        reconstructed.push_str(&page.text);
        pages += 1;
        match page.truncation_notice {
            None => break,
            Some(notice) => {
                assert!(
                    notice.starts_with(&format!(
                        "[broxy log truncated: response limit {MAX_SLICE_RESPONSE_BYTES} bytes reached, emitted lines {cursor}..="
                    )),
                    "unexpected complete-archive limit notice: {notice}"
                );
                assert!(
                    notice.contains(&format!("; archive complete 1..={total_lines}]")),
                    "missing archive complete marker: {notice}"
                );
                assert!(!notice.contains("retained lines"), "false eviction notice: {notice}");
                let next_str = notice
                    .split_once(", next ")
                    .and_then(|(_, rest)| rest.split("..=").next())
                    .ok_or_else(|| format!("missing next line in notice: {notice}"))?;
                let next_line: usize = next_str.parse()?;
                assert!(next_line > cursor, "no forward progress: {next_line} <= {cursor}");
                cursor = next_line;
            }
        }
    }
    assert!(pages >= 3, "expected >= 3 bounded pages, got {pages}");
    assert_eq!(reconstructed, payload);

    // Numbered slice + parse_numbered_slice round-trip on complete >1 MiB archive.
    let numbered = store.slice_at(h_complete.as_str(), 1, total_lines, 20)?;
    let parsed = parse_numbered_slice(&numbered, 1)?;
    assert!(parsed.text.len() <= MAX_SLICE_RESPONSE_BYTES);
    let parsed_notice = parsed
        .truncation_notice
        .as_deref()
        .ok_or("expected response limit notice on numbered slice")?;
    assert!(
        parsed_notice.contains("response limit ")
            && parsed_notice.contains(&format!("archive complete 1..={total_lines}]")),
        "{parsed_notice}"
    );
    assert!(payload.starts_with(&parsed.text));

    // Also verify ReportMode::Plain annotates full-archive excerpt honestly.
    let h_plain = log_handle("9999000011113333")?;
    let (_, plain_report) =
        store_archived(&mut store, h_plain, &payload, 32 * 1024, ReportMode::Plain, 15)?;
    assert!(
        plain_report.text.contains("summary excerpt (full archive retained)")
            && !plain_report.text.contains("capture truncated"),
        "{}",
        plain_report.text
    );

    // 2) Evicted BlockLog with retained < 512 KiB: Case 3 (`retained lines {bounds}` only).
    let mut seed = 0x1234_abcd_5678_ef01u64;
    let mut noise = String::with_capacity(950 * 1024);
    let mut noise_lines = 0usize;
    while noise.len() < 920 * 1024 {
        noise.push_str(&pseudo_random_ascii_line(&mut seed, 78));
        noise_lines += 1;
    }
    let h_evicted_small = log_handle("9999000011114444")?;
    let (cap_small, small_report) = store_archived(
        &mut store,
        h_evicted_small.clone(),
        &noise,
        32 * 1024,
        ReportMode::Plain,
        20,
    )?;
    assert!(cap_small.truncated && cap_small.block_log.raw_bytes() <= MAX_SLICE_RESPONSE_BYTES);
    assert!(
        small_report.text.contains("capture truncated")
            && !small_report.text.contains("summary excerpt (full archive retained)"),
        "{}",
        small_report.text
    );
    let small_slice = store.slice_raw_at(h_evicted_small.as_str(), 1, noise_lines, 25)?;
    assert!(small_slice.text.len() <= MAX_SLICE_RESPONSE_BYTES);
    let small_notice = small_slice
        .truncation_notice
        .as_deref()
        .ok_or("expected retained lines notice")?;
    assert!(
        small_notice.starts_with("[broxy log truncated: retained lines ")
            && !small_notice.contains("response limit")
            && !small_notice.contains("archive complete"),
        "{small_notice}"
    );

    // 3) Evicted BlockLog with retained > 512 KiB (9+ MiB zip-bomb capped at 8 MiB raw):
    //    Case 4 (`retained lines {bounds}; response limit ...`).
    let mut zip = CaptureArchive::new();
    let chunk = "k=v a=1 b=2 c=3 d=4 e=5 f=6 g=7 h=8 i=9 j=0\n".repeat(1024);
    for _ in 0..210 {
        zip.push(&chunk);
    }
    let cap_zip = zip.finish();
    assert!(cap_zip.truncated && cap_zip.block_log.raw_bytes() > MAX_SLICE_RESPONSE_BYTES);
    let zip_total = cap_zip.block_log.total_source_lines();
    let zip_map = LineMap::new(cap_zip.excerpt_jumps.clone(), cap_zip.excerpt.lines().count())?;
    let h_zip = log_handle("9999000011115555")?;
    let zip_report = RedactedTranscript {
        capture: TranscriptCapture::Combined(cap_zip.excerpt),
        outcome: ExitOutcome::Success,
        truncated: cap_zip.truncated,
    }
    .report_archived_stored(
        cap_zip.block_log,
        zip_map,
        0,
        (&mut store, h_zip.clone(), 30),
        ReportMode::Plain,
    );
    assert!(
        zip_report.text.contains("capture truncated")
            && !zip_report.text.contains("summary excerpt (full archive retained)"),
        "{}",
        zip_report.text
    );
    let zip_slice = store.slice_raw_at(h_zip.as_str(), 1, zip_total, 35)?;
    assert!(zip_slice.text.len() <= MAX_SLICE_RESPONSE_BYTES);
    let zip_notice = zip_slice
        .truncation_notice
        .as_deref()
        .ok_or("expected combined eviction + response limit notice")?;
    assert!(
        zip_notice.starts_with("[broxy log truncated: retained lines ")
            && zip_notice.contains(&format!(
                "; response limit {MAX_SLICE_RESPONSE_BYTES} bytes reached, emitted lines 1..="
            ))
            && zip_notice.contains(", next ")
            && !zip_notice.contains("archive complete"),
        "{zip_notice}"
    );
    let zip_numbered = store.slice_at(h_zip.as_str(), 1, zip_total, 35)?;
    let zip_parsed = parse_numbered_slice(&zip_numbered, 1)?;
    assert!(zip_parsed.text.len() <= MAX_SLICE_RESPONSE_BYTES);
    assert!(
        zip_parsed
            .truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("retained lines ") && n.contains("; response limit ")),
        "{:?}",
        zip_parsed.truncation_notice
    );
    Ok(())
}
