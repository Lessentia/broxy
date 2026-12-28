//! Integration, parity, and adversarial tests for compressed block-RAM capture (`CaptureArchive`)
//! and `BlockLog`-backed `LogStore` queries (`grep`, `slice`, `slice_raw`, `view_at`, `facts_at`, `triage_at`).

use std::error::Error;
use std::num::NonZeroUsize;

use broxy_logzoom::{
    BlockLog, ByteBudget, CaptureArchive, Context, ExitOutcome, FactKey, FactQuery, LineRange,
    LogEntry, LogStore, LogStoreConfig, LogView, LogZoomError, MAX_ARCHIVE_RAW_BYTES,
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

#[test]
fn review_gap_preserves_regex_lookaround_but_blocks_crossing() -> TestResult {
    for next in ["B", "雪", "!", " "] {
        let mut store = LogStore::new();
        let handle = log_handle("1234aaaabbbb1234")?;
        let archive = BlockLog::try_build_from_segments(
            vec![(1, "A\n".into()), (3, format!("{next}\n"))],
            3,
            true,
        )?;
        RedactedTranscript {
            capture: TranscriptCapture::Combined(format!("A\n{next}\n")),
            outcome: ExitOutcome::Success,
            truncated: true,
        }
        .report_archived_stored(
            archive,
            LineMap::new(vec![(2, 1)], 2)?,
            0,
            (&mut store, handle.clone(), 1),
            ReportMode::Plain,
        );
        let word = matches!(next, "B" | "雪");
        for (pattern, hit) in [
            (r"A\n\b", word),
            (r"A\n\B", !word),
            (r"A\n\z", false),
            (r"A\n.", false),
            (r"(?m)^A$", true),
            (r"\AA", true),
        ] {
            let matches = store.grep_at(handle.as_str(), pattern, 10, 2)?;
            assert_eq!(matches.len(), usize::from(hit), "{pattern} before {next}");
        }
    }
    Ok(())
}

#[test]
fn review_fallback_advertises_only_stored_source_coordinates() -> TestResult {
    for (cap, expected, partial, second) in [
        (4, "1..=1", false, ""),
        (6, "1..=1, 100..=100", true, "tw\n"),
        (7, "1..=1, 100..=100", false, "two\n"),
        (8, "1..=1, 100..=100", false, "two\n"),
    ] {
        let mut store = LogStore::with_config(LogStoreConfig {
            max_total_bytes: cap,
            ..LogStoreConfig::default()
        });
        let handle = log_handle("1234bbbbcccc1234")?;
        let archive = BlockLog::try_build_from_segments(
            vec![(1, "one\n".into()), (100, "two\nthree\n".into())],
            101,
            true,
        )?;
        let report = RedactedTranscript {
            capture: TranscriptCapture::Combined("one\ntwo\nthree\n".into()),
            outcome: ExitOutcome::Success,
            truncated: true,
        }
        .report_archived_stored(
            archive,
            LineMap::new(vec![(2, 98)], 3)?,
            0,
            (&mut store, handle.clone(), 1),
            ReportMode::Plain,
        );
        let message = format!("store truncated, retained lines={expected}");
        assert!(report.text.contains(&message), "cap {cap}: {}", report.text);
        assert_eq!(report.text.contains("(last line partial)"), partial);
        assert!(
            store
                .slice_raw_at(handle.as_str(), 2, 2, 2)?
                .text
                .is_empty()
        );
        let tail = store.slice_raw_at(handle.as_str(), 100, 100, 2)?;
        assert_eq!(tail.text, second);
        if partial {
            assert!(tail.truncation_notice.is_some());
        }
    }
    Ok(())
}

#[test]
fn review_grep_pages_keep_rows_whole_and_resume_at_the_first_omission() -> TestResult {
    let mut store = LogStore::new();
    let handle = log_handle("1234ccccdddd1234")?;
    let row = format!("hit {}\n", "x".repeat(1019));
    let (captured, _) = store_archived(
        &mut store,
        handle.clone(),
        &row.repeat(5000),
        8192,
        ReportMode::Plain,
        1,
    )?;
    assert!(!captured.truncated);
    let (hits, notice) = store.grep_with_notice_at(handle.as_str(), "hit", 5000, 2)?;
    // In-process callers have no transport envelope.
    assert_eq!(hits.len(), 5000);
    assert!(hits.iter().all(|hit| hit.text == row.trim_end()));
    assert!(notice.is_none());
    let page = store.view_at(
        handle.as_str(),
        LogView::Grep {
            pattern: "hit".into(),
            from: NonZeroUsize::MIN,
            context: Context::try_from(0)?,
            output: ViewFormat::Raw,
            max_matches: 5000,
        },
        2,
    )?;
    assert_eq!(page.text.len(), MAX_SLICE_RESPONSE_BYTES);
    assert_eq!(page.text, row.repeat(512));
    let note = page.truncation_notice.ok_or("missing raw continuation")?;
    assert!(note.contains("--from 513 "), "{note}");
    for ctx in [0, 1] {
        let multi = store.view_at(
            handle.as_str(),
            LogView::Grep {
                pattern: r"(?s)\A.*\z".into(),
                from: NonZeroUsize::MIN,
                context: Context::try_from(ctx)?,
                output: ViewFormat::Raw,
                max_matches: 1,
            },
            2,
        )?;
        assert_eq!(multi.text, page.text);
        let next = multi.truncation_notice.ok_or("missing match tail")?;
        assert!(next.contains("513..5000"), "{next}");
        assert!(!next.contains("--from 1 "), "{next}");
    }
    Ok(())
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
    const ALPHABET: &[u8] = concat!(
        "ABCDEFGHIJKLM",
        "NOPQRSTUVWXYZ",
        "abcdefghijklm",
        "nopqrstuvwxyz",
        "0123456789+/"
    )
    .as_bytes();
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
    let excerpt_map = LineMap::new(
        captured.excerpt_jumps.clone(),
        captured.excerpt.lines().count(),
    )?;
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
        let compressed =
            compress_block(&raw).ok_or_else(|| format!("expected compression for {label}"))?;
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
        (
            "truncated_match_varint",
            &[0x1F, b'a', 0x01, 0x00, 0xFF],
            300,
        ),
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
        let (captured, report) = store_archived(
            &mut store,
            handle.clone(),
            &payload,
            37_000,
            ReportMode::Agent,
            10,
        )?;

        assert!(
            captured.block_log.ram_bytes() <= CAPTURE_BYTES,
            "{fmt_name} ram={} exceeded CAPTURE_BYTES",
            captured.block_log.ram_bytes()
        );
        assert!(!captured.truncated, "{fmt_name} must be lossless");
        assert!(
            !captured.block_log.is_truncated(),
            "{fmt_name} block_log truncated"
        );
        assert_eq!(captured.block_log.line_count(), total_lines);
        assert_eq!(report.log_ref.as_ref(), Some(&handle));
        assert!(
            !report.text.contains("capture truncated"),
            "{fmt_name} falsely claimed capture truncated: {}",
            report.text
        );
        assert!(
            report
                .text
                .contains("summary excerpt (full archive retained)"),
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
                page.text.starts_with(&format!("{expected_line}: ")) && page.text.contains(needle),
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
            assert!(
                raw.text.contains(needle.as_str()),
                "{fmt_name} slice_raw missed {needle}"
            );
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
            assert_eq!(
                facts.truncation_notice, None,
                "{fmt_name} unexpected facts notice"
            );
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
        text.push_str(&format!(
            "filler row={filler_idx:05} status=ok payload=same\n"
        ));
    }
    // Cross the first 32 KiB block boundary with `a\nb` and `x BEGIN\nEND`.
    text.push_str("a\nb\nx BEGIN\nEND\n\n");
    while text.len() < 70 * 1024 {
        filler_idx += 1;
        text.push_str(&format!(
            "filler row={filler_idx:05} status=ok payload=same\n"
        ));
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
        assert_eq!(
            block_hits, plain_hits,
            "grep parity failed for pattern={pat}"
        );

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
            assert_eq!(
                block_page.text, plain_page.text,
                "view text mismatch for {pat}"
            );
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
    store_archived(
        &mut empty_store,
        empty_h.clone(),
        "",
        1024,
        ReportMode::Plain,
        1,
    )?;
    for (label, store, handle) in [
        ("nonempty", &mut block_store, &block_h),
        ("empty", &mut empty_store, &empty_h),
    ] {
        let err = store.grep_at(handle.as_str(), "PRIVATE_SECRET_MARKER[", 10, 2);
        match err {
            Err(LogZoomError::InvalidPattern(msg)) => {
                assert!(
                    !msg.contains("PRIVATE_SECRET_MARKER"),
                    "{label} echoed pattern: {msg}"
                );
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
    .report_partial_stored(
        LineMap::default(),
        0,
        Some((&mut p_same, ph.clone(), 1)),
        ReportMode::Plain,
    );
    store_archived(
        &mut b_same,
        bh.clone(),
        &same_lines,
        4096,
        ReportMode::Plain,
        1,
    )?;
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
    let gap_map = LineMap::new(
        cap_gap.excerpt_jumps.clone(),
        cap_gap.excerpt.lines().count(),
    )?;
    RedactedTranscript {
        capture: TranscriptCapture::Combined(cap_gap.excerpt),
        outcome: ExitOutcome::Success,
        truncated: true,
    }
    .report_archived_stored(
        cap_gap.block_log,
        gap_map,
        0,
        (&mut gap_store, gh.clone(), 1),
        ReportMode::Plain,
    );

    let anchored = gap_store.grep_at(gh.as_str(), "^BEGIN_SEG", 10, 2)?;
    assert_eq!(anchored.len(), 1);
    assert_eq!(anchored[0].line_number, 1);
    assert_eq!(anchored[0].text, "BEGIN_SEG a");
    let greedy = gap_store.grep_at(gh.as_str(), "(?s)BEGIN_SEG.*END_SEG", 10, 2)?;
    assert_eq!(greedy.len(), 2);
    assert_eq!(greedy[0].text, "BEGIN_SEG a");
    assert_eq!(greedy[1].text, "BEGIN_SEG b");
    assert!(
        gap_store
            .grep_at(gh.as_str(), r"END_SEG\nBEGIN_SEG", 10, 2)?
            .is_empty()
    );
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
    let (cap_noise, _) = store_archived(
        &mut store,
        h_noise.clone(),
        &noise,
        32 * 1024,
        ReportMode::Agent,
        10,
    )?;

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
    store_archived(
        &mut tiny_store,
        h_tiny.clone(),
        &payload,
        8192,
        ReportMode::Plain,
        10,
    )?;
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
    store_archived(
        &mut ttl_store,
        h_ttl.clone(),
        &canary_payload,
        16 * 1024,
        ReportMode::Agent,
        500,
    )?;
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

    store_archived(
        &mut ttl_store,
        h_ttl.clone(),
        &canary_payload,
        16 * 1024,
        ReportMode::Agent,
        2000,
    )?;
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
fn known_gaps_override_a_caller_claim_of_completeness() -> TestResult {
    let intact = BlockLog::try_build_from_segments(vec![(1, "one\ntwo".into())], 2, false)?;
    assert!(!intact.is_truncated());
    for segments in [
        vec![(1, "one\n".into()), (3, "three".into())],
        vec![(2, "two\nthree".into())],
        vec![(1, "one\ntwo".into())],
        vec![],
    ] {
        let log = BlockLog::try_build_from_segments(segments, 3, false)?;
        assert!(log.is_truncated());
    }
    Ok(())
}

#[test]
fn expired_archives_cannot_promise_a_complete_copy() -> TestResult {
    let payload = "log entry retained only in the archive\n".repeat(18_000);
    for (ttl_ms, now) in [(0, 1), (100, u64::MAX)] {
        let mut store = LogStore::with_config(LogStoreConfig {
            ttl_ms,
            ..LogStoreConfig::default()
        });
        let (captured, report) = store_archived(
            &mut store,
            log_handle("aaaabbbbccccdddd")?,
            &payload,
            8192,
            ReportMode::Agent,
            now,
        )?;
        assert!(!captured.truncated && !captured.excerpt_jumps.is_empty());
        assert!(report.log_ref.is_none());
        assert!(!report.text.contains("full archive retained"));
        assert!(report.text.contains("store truncated"));
    }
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
        (
            "duplicate_start",
            vec![(1, "a\n".into()), (1, "b\n".into())],
        ),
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
fn block_log_requires_newlines_between_segments_but_not_at_eof() -> TestResult {
    let invalid =
        BlockLog::try_build_from_segments(vec![(1, "A".into()), (3, "B\n".into())], 3, true);
    assert!(matches!(invalid, Err("unterminated non-final segment")));

    let middle = BlockLog::try_build_from_segments(
        vec![(1, "A\n".into()), (2, "B".into()), (3, "C\n".into())],
        3,
        false,
    );
    assert!(matches!(middle, Err("unterminated non-final segment")));

    for (last, expected) in [("B\n", "A\nB\n"), ("B", "A\nB")] {
        let log =
            BlockLog::try_build_from_segments(vec![(1, "A\n".into()), (3, last.into())], 3, true)?;
        let (text, jumps) = log.build_bounded_excerpt()?;
        assert_eq!(text, expected);
        assert_eq!(jumps, vec![(2, 1)]);
        LineMap::new(jumps, text.lines().count())?;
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
    let (captured, report) = store_archived(
        &mut store,
        h_complete.clone(),
        &payload,
        32 * 1024,
        ReportMode::Agent,
        10,
    )?;
    assert!(!captured.truncated && !captured.block_log.is_truncated());
    assert!(!captured.excerpt_jumps.is_empty());
    assert!(
        report
            .text
            .contains("summary excerpt (full archive retained)")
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
                assert!(
                    !notice.contains("retained lines"),
                    "false eviction notice: {notice}"
                );
                let next_str = notice
                    .split_once(", next ")
                    .and_then(|(_, rest)| rest.split("..=").next())
                    .ok_or_else(|| format!("missing next line in notice: {notice}"))?;
                let next_line: usize = next_str.parse()?;
                assert!(
                    next_line > cursor,
                    "no forward progress: {next_line} <= {cursor}"
                );
                cursor = next_line;
            }
        }
    }
    assert!(pages >= 3, "expected >= 3 bounded pages, got {pages}");
    assert_eq!(reconstructed, payload);

    // Numbered slice + parse_numbered_slice round-trip on complete >1 MiB archive.
    let numbered = store.slice_at(h_complete.as_str(), 1, total_lines, 20)?;
    assert!(
        numbered.len() <= MAX_SLICE_RESPONSE_BYTES,
        "numbered slice with notice exceeded response cap: {}",
        numbered.len()
    );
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
    let (_, plain_report) = store_archived(
        &mut store,
        h_plain,
        &payload,
        32 * 1024,
        ReportMode::Plain,
        15,
    )?;
    assert!(
        plain_report
            .text
            .contains("summary excerpt (full archive retained)")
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
            && !small_report
                .text
                .contains("summary excerpt (full archive retained)"),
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
    let zip_map = LineMap::new(
        cap_zip.excerpt_jumps.clone(),
        cap_zip.excerpt.lines().count(),
    )?;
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
            && !zip_report
                .text
                .contains("summary excerpt (full archive retained)"),
        "{}",
        zip_report.text
    );
    let zip_slice = store.slice_raw_at(h_zip.as_str(), 1, zip_total, 35)?;
    check_evicted_pages(
        &mut store,
        h_zip.as_str(),
        chunk.lines().next().ok_or("empty row")?,
    )?;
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
    assert!(
        zip_numbered.len() <= MAX_SLICE_RESPONSE_BYTES,
        "numbered zip slice with notice exceeded response cap: {}",
        zip_numbered.len()
    );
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

    // 4) Sub-range inside the contiguous head of the evicted zip-bomb archive (`1..=16384`):
    //    must NEVER claim `archive complete`, while a short query (`1..=100`) emits NO false notice.
    let short_raw = store.slice_raw_at(h_zip.as_str(), 1, 100, 35)?;
    assert_eq!(short_raw.truncation_notice, None);
    assert_eq!(short_raw.text.lines().count(), 100);
    let short_num = store.slice_at(h_zip.as_str(), 1, 100, 35)?;
    assert!(!short_num.contains("[broxy log truncated:"));
    assert_eq!(short_num.lines().count(), 100);

    let head_end = 16_384usize;
    let mut head_reconstructed = String::new();
    let mut head_cursor = 1usize;
    let mut head_pages = 0usize;
    loop {
        let page = store.slice_raw_at(h_zip.as_str(), head_cursor, head_end, 35)?;
        assert!(page.text.len() <= MAX_SLICE_RESPONSE_BYTES);
        head_reconstructed.push_str(&page.text);
        head_pages += 1;
        match page.truncation_notice {
            None => break,
            Some(notice) => {
                assert!(
                    !notice.contains("archive complete"),
                    "truncated archive falsely claimed archive complete on head slice: {notice}"
                );
                assert!(
                    notice.starts_with("[broxy log truncated: retained lines ")
                        && notice.contains(&format!(
                            "; response limit {MAX_SLICE_RESPONSE_BYTES} bytes reached, emitted lines {head_cursor}..="
                        ))
                        && notice.contains(&format!("..={head_end}]")),
                    "unexpected truncated-head notice: {notice}"
                );
                let next_str = notice
                    .split_once(", next ")
                    .and_then(|(_, rest)| rest.split("..=").next())
                    .ok_or_else(|| format!("missing next line in notice: {notice}"))?;
                let next_line: usize = next_str.parse()?;
                assert!(
                    next_line > head_cursor,
                    "no progress: {next_line} <= {head_cursor}"
                );
                head_cursor = next_line;
            }
        }
    }
    assert!(
        head_pages >= 2,
        "expected >= 2 pages for 1..={head_end}, got {head_pages}"
    );
    assert_eq!(head_reconstructed.lines().count(), head_end);

    let head_numbered = store.slice_at(h_zip.as_str(), 1, head_end, 35)?;
    assert!(
        head_numbered.len() <= MAX_SLICE_RESPONSE_BYTES,
        "head numbered slice exceeded cap: {}",
        head_numbered.len()
    );
    let head_parsed = parse_numbered_slice(&head_numbered, 1)?;
    let head_notice = head_parsed
        .truncation_notice
        .as_deref()
        .ok_or("expected response limit notice on 1..=16384 numbered slice")?;
    assert!(
        !head_notice.contains("archive complete")
            && head_notice.starts_with("[broxy log truncated: retained lines ")
            && head_notice.contains("; response limit ")
            && head_notice.contains(&format!("..={head_end}]")),
        "unexpected numbered truncated-head notice: {head_notice}"
    );
    Ok(())
}

#[test]
fn indivisible_oversized_lines_fail_closed_within_response_cap_without_looping() -> TestResult {
    // Exact raw boundary: 524_287 bytes + '\n' == 524_288 (fits raw, exceeds numbered).
    let entry_524287 = LogEntry::from_cleaned(
        log_handle("aaaa000011110001")?,
        "a".repeat(MAX_SLICE_RESPONSE_BYTES - 1),
        100,
    );
    let raw_fit = entry_524287.slice_raw(1, 1)?;
    assert_eq!(raw_fit.text.len(), MAX_SLICE_RESPONSE_BYTES);
    assert_eq!(raw_fit.truncation_notice, None);
    let num_over = entry_524287.slice(1, 1)?;
    assert!(num_over.len() <= MAX_SLICE_RESPONSE_BYTES);
    let num_over_parsed = parse_numbered_slice(&num_over, 1)?;
    assert!(num_over_parsed.text.is_empty());
    let num_over_notice = num_over_parsed
        .truncation_notice
        .as_deref()
        .ok_or("expected oversized notice for 524_287-byte numbered line")?;
    assert!(
        num_over_notice.contains("exceeds response limit") && !num_over_notice.contains("next "),
        "{num_over_notice}"
    );

    // Exact numbered boundary: "1: " (3) + 524_284 + '\n' (1) == 524_288 fits; +1 fails closed.
    let entry_num_exact = LogEntry::from_cleaned(
        log_handle("aaaa000011110002")?,
        "b".repeat(MAX_SLICE_RESPONSE_BYTES - 4),
        100,
    );
    let num_exact = entry_num_exact.slice(1, 1)?;
    assert_eq!(num_exact.len(), MAX_SLICE_RESPONSE_BYTES);
    assert!(!num_exact.contains("[broxy log truncated:"));

    let entry_num_plus_one = LogEntry::from_cleaned(
        log_handle("aaaa000011110003")?,
        "b".repeat(MAX_SLICE_RESPONSE_BYTES - 3),
        100,
    );
    let num_plus_one = entry_num_plus_one.slice(1, 1)?;
    assert!(num_plus_one.len() <= MAX_SLICE_RESPONSE_BYTES);
    let parsed_plus_one = parse_numbered_slice(&num_plus_one, 1)?;
    assert!(parsed_plus_one.text.is_empty());
    assert!(
        parsed_plus_one
            .truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("exceeds response limit") && !n.contains("next "))
    );

    // Indivisible single lines at 524_288, 524_289, and multi-byte UTF-8 > 524_288.
    let oversized_cases: [(&str, String); 4] = [
        ("ascii_524288_no_nl", "x".repeat(MAX_SLICE_RESPONSE_BYTES)),
        (
            "ascii_524289_no_nl",
            "y".repeat(MAX_SLICE_RESPONSE_BYTES + 1),
        ),
        (
            "utf8_2byte_524288",
            "ж".repeat(MAX_SLICE_RESPONSE_BYTES / 2),
        ),
        (
            "utf8_4byte_524292",
            "😀".repeat(MAX_SLICE_RESPONSE_BYTES / 4 + 1),
        ),
    ];
    for (idx, (label, line)) in oversized_cases.into_iter().enumerate() {
        let entry =
            LogEntry::from_cleaned(log_handle(&format!("aaaa00002222000{idx}"))?, line, 100);
        let raw = entry.slice_raw(1, 1)?;
        assert!(
            raw.text.is_empty(),
            "{label}: raw must not emit partial line"
        );
        let raw_notice = raw
            .truncation_notice
            .as_deref()
            .ok_or_else(|| format!("{label}: missing raw oversized notice"))?;
        assert!(
            raw_notice.contains("line 1 (")
                && raw_notice.contains("exceeds response limit")
                && raw_notice.contains("cannot emit complete line")
                && !raw_notice.contains("next "),
            "{label}: bad raw notice: {raw_notice}"
        );

        let numbered = entry.slice(1, 1)?;
        assert!(
            numbered.len() <= MAX_SLICE_RESPONSE_BYTES,
            "{label}: numbered len={} exceeded cap",
            numbered.len()
        );
        let parsed = parse_numbered_slice(&numbered, 1)?;
        assert!(
            parsed.text.is_empty(),
            "{label}: numbered must not emit partial line"
        );
        let num_notice = parsed
            .truncation_notice
            .as_deref()
            .ok_or_else(|| format!("{label}: missing numbered oversized notice"))?;
        assert!(
            num_notice.contains("line 1 (")
                && num_notice.contains("exceeds response limit")
                && num_notice.contains("cannot emit complete line")
                && !num_notice.contains("next "),
            "{label}: bad numbered notice: {num_notice}"
        );
    }

    // Multi-byte UTF-8 just below raw boundary fits raw cleanly and fails closed on numbered.
    let utf8_fit = LogEntry::from_cleaned(
        log_handle("aaaa000022220009")?,
        "ж".repeat(MAX_SLICE_RESPONSE_BYTES / 2 - 1),
        100,
    );
    let utf8_raw = utf8_fit.slice_raw(1, 1)?;
    assert_eq!(utf8_raw.text.len(), MAX_SLICE_RESPONSE_BYTES - 1);
    assert_eq!(utf8_raw.truncation_notice, None);
    let utf8_num = utf8_fit.slice(1, 1)?;
    assert!(utf8_num.len() <= MAX_SLICE_RESPONSE_BYTES);
    assert!(parse_numbered_slice(&utf8_num, 1)?.text.is_empty());

    // Oversized line followed by a normal line strictly advances `next 2..=2` (no 1..=1 loop).
    let mixed = LogEntry::from_cleaned(
        log_handle("aaaa000033330001")?,
        format!("{}\ntail_ok\n", "z".repeat(MAX_SLICE_RESPONSE_BYTES + 1)),
        100,
    );
    let mixed_raw = mixed.slice_raw(1, 2)?;
    assert!(mixed_raw.text.is_empty());
    assert!(
        mixed_raw
            .truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("exceeds response limit") && n.contains(", next 2..=2;")),
        "{:?}",
        mixed_raw.truncation_notice
    );
    let mixed_num = mixed.slice(1, 2)?;
    assert!(mixed_num.len() <= MAX_SLICE_RESPONSE_BYTES);
    let mixed_num_parsed = parse_numbered_slice(&mixed_num, 1)?;
    assert!(mixed_num_parsed.text.is_empty());
    assert!(
        mixed_num_parsed
            .truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("exceeds response limit") && n.contains(", next 2..=2;")),
        "{:?}",
        mixed_num_parsed.truncation_notice
    );
    let tail_raw = mixed.slice_raw(2, 2)?;
    assert_eq!(tail_raw.text, "tail_ok\n");
    assert_eq!(tail_raw.truncation_notice, None);
    assert_eq!(mixed.slice(2, 2)?, "2: tail_ok\n");

    // Normal prefix line + oversized middle line + normal tail: emits prefix, discloses line 2,
    // and advances strictly to `next 3..=3`.
    let mid_over = LogEntry::from_cleaned(
        log_handle("aaaa000033330003")?,
        format!("ok\n{}\nend\n", "w".repeat(MAX_SLICE_RESPONSE_BYTES + 1)),
        100,
    );
    let mid_over_raw = mid_over.slice_raw(1, 3)?;
    assert_eq!(mid_over_raw.text, "ok\n");
    assert!(
        mid_over_raw.truncation_notice.as_deref().is_some_and(|n| {
            n.contains("emitted lines 1..=1; line 2 (")
                && n.contains("exceeds response limit")
                && n.contains(", next 3..=3;")
        }),
        "{:?}",
        mid_over_raw.truncation_notice
    );
    let mid_over_num = mid_over.slice(1, 3)?;
    assert!(mid_over_num.len() <= MAX_SLICE_RESPONSE_BYTES);
    let mid_over_parsed = parse_numbered_slice(&mid_over_num, 1)?;
    assert_eq!(mid_over_parsed.text, "ok\n");
    assert_eq!(mid_over.slice_raw(3, 3)?.text, "end\n");

    // Line that fits alone in `slice(1, 1)` (524_282 B) but not alongside line 2 (15 B) or a
    // continuation notice stays <= MAX_SLICE_RESPONSE_BYTES and directs single-line fetch `1..=1`.
    let tight = LogEntry::from_cleaned(
        log_handle("aaaa000033330002")?,
        format!(
            "{}\ntail_ok_row\n",
            "q".repeat(MAX_SLICE_RESPONSE_BYTES - 10)
        ),
        100,
    );
    let tight_pair = tight.slice(1, 2)?;
    assert!(tight_pair.len() <= MAX_SLICE_RESPONSE_BYTES);
    let tight_parsed = parse_numbered_slice(&tight_pair, 1)?;
    assert!(tight_parsed.text.is_empty());
    assert!(
        tight_parsed.truncation_notice.as_deref().is_some_and(|n| {
            n.contains("fetch single line 1..=1") && n.contains("then next 2..=2")
        }),
        "{:?}",
        tight_parsed.truncation_notice
    );
    let tight_first = tight.slice(1, 1)?;
    assert!(tight_first.len() <= MAX_SLICE_RESPONSE_BYTES);
    assert!(!tight_first.contains("[broxy log truncated:"));
    assert_eq!(tight.slice(2, 2)?, "2: tail_ok_row\n");
    Ok(())
}

fn check_evicted_pages(store: &mut LogStore, handle: &str, body: &str) -> TestResult {
    let boundary = store.slice_at(handle, 46_935, 71_521, 35)?;
    let parsed = parse_numbered_slice(&boundary, 46_935)?;
    assert_eq!(parsed.text, format!("{body}\n{body}\n"));
    assert_eq!(
        parsed.truncation_notice.as_deref(),
        Some("[broxy log truncated: retained lines 1..=46935, 71521..=215040]")
    );
    assert_eq!(
        parse_numbered_slice(&store.slice_at(handle, 46_936, 71_521, 35)?, 46_936)?.text,
        format!("{body}\n")
    );

    let mut expected = (1usize..=46_935).chain(71_521..=215_040).peekable();
    let mut start = 1;
    loop {
        assert_eq!(expected.peek(), Some(&start));
        let page = store.slice_at(handle, start, 215_040, 35)?;
        assert!(page.len() <= MAX_SLICE_RESPONSE_BYTES);
        let raw = parse_numbered_slice(&page, start)?;
        assert!(!raw.text.is_empty());
        let mut numbered = page.lines();
        for line in raw.text.lines() {
            let source = expected.next().ok_or("extra row")?;
            assert_eq!(line, body);
            assert_eq!(
                numbered.next().ok_or("missing row")?,
                format!("{source}: {body}")
            );
        }
        let Some(note) = raw.truncation_notice else {
            break;
        };
        let (_, next) = note.split_once(", next ").ok_or("missing continuation")?;
        start = next.split_once("..=").ok_or("missing end")?.0.parse()?;
    }
    assert_eq!(expected.next(), None);
    for (pattern, missing) in [("absent_pattern", true), ("k=v", false)] {
        let (hits, notice) = store.grep_with_notice_at(handle, pattern, 1, 35)?;
        assert_eq!(hits.is_empty(), missing);
        let warning = notice.as_deref().ok_or("missing warning")?;
        assert_eq!(warning, "capture incomplete: searched retained lines only");
        let page = store.view_at(
            handle,
            LogView::Grep {
                pattern: pattern.to_owned(),
                max_matches: 1,
                from: NonZeroUsize::MIN,
                context: Context::try_from(0)?,
                output: ViewFormat::Raw,
            },
            35,
        )?;
        assert!(
            page.truncation_notice
                .ok_or("missing notice")?
                .starts_with(warning)
        );
    }
    Ok(())
}

#[test]
fn only_declared_gaps_allow_numbered_rows_to_skip() -> TestResult {
    let ranges = "1..=2, 5..=6, 9..=10";
    for (rows, bounds) in [
        ("1: a\n5: b\n", ranges),
        ("2: a\n6: b\n", ranges),
        ("2: a\n9: b\n", ranges),
        ("2: a\n3: b\n", ranges),
        ("2: a\n2: b\n", ranges),
        ("5: a\n2: b\n", ranges),
        ("2: a\n5: b\n", "1..=2, 5..=4"),
        ("2: a\n5: b\n", "1..=2, 5..=6, 6..=9"),
        ("2: a\n5: b\n", "1..=2, 5..=6, junk"),
    ] {
        let start = rows.split_once(':').ok_or("missing prefix")?.0.parse()?;
        let page = format!("{rows}[broxy log truncated: retained lines {bounds}]\n");
        assert_eq!(
            parse_numbered_slice(&page, start),
            Err(LogZoomError::InvalidSliceFormat)
        );
    }
    Ok(())
}

#[test]
fn fetch_individually_only_if_the_mandatory_single_line_notice_fits() -> TestResult {
    let mut store = LogStore::new();
    let handle = log_handle("aaaa000044440001")?;
    let body = "x".repeat(524_284);
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(format!("{body}\ny")),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    for omitted in [0, 1] {
        transcript.report_partial_stored(
            LineMap::new(vec![(2, 1)], 2)?,
            omitted,
            Some((&mut store, handle.clone(), 0)),
            ReportMode::Plain,
        );
        let page = store.slice(handle.as_str(), 1, 3)?;
        let single = store.slice(handle.as_str(), 1, 1)?;
        assert!(page.len() <= MAX_SLICE_RESPONSE_BYTES);
        assert!(single.len() <= MAX_SLICE_RESPONSE_BYTES);
        assert!(parse_numbered_slice(&page, 1)?.text.is_empty());
        if omitted == 0 {
            assert!(page.contains("fetch single line 1..=1, then next 3..=3"));
            assert!(!page.contains("exceeds response limit"));
            assert_eq!(single, format!("1: {body}\n"));
        } else {
            for result in [&page, &single] {
                assert!(result.contains("exceeds response limit"));
                assert!(result.contains("omitted 1 malformed private JSON line"));
                assert!(!result.contains("fetch single line"));
            }
            let (_, note) = store.grep_with_notice_at(handle.as_str(), "absent", 1, 0)?;
            let note = note.ok_or("missing combined notice")?;
            assert!(note.contains("capture incomplete") && note.contains("omitted 1"));
        }
    }
    Ok(())
}

#[test]
fn partial_last_line_cannot_drop_its_notice_even_when_requested_alone() -> TestResult {
    let mut store = LogStore::with_config(LogStoreConfig {
        max_total_bytes: 524_284,
        ..LogStoreConfig::default()
    });
    let handle = log_handle("aaaa000044440005")?;
    store.ingest(
        handle.clone(),
        &"x".repeat(524_285),
        &broxy_logzoom::DigestConfig::default(),
    );
    let single = store.slice(handle.as_str(), 1, 1)?;
    let raw = store.slice_raw(handle.as_str(), 1, 1)?;
    assert!(raw.text.is_empty());
    for notice in [single, raw.truncation_notice.ok_or("missing truncation")?] {
        assert!(notice.len() <= MAX_SLICE_RESPONSE_BYTES);
        assert!(notice.contains("retained lines 1..=1"));
        assert!(notice.contains("exceeds response limit"));
        assert!(!notice.contains("fetch single line"));
    }
    let (hits, notice) = store.grep_with_notice_at(handle.as_str(), "missing", 1, 0)?;
    assert!(hits.is_empty());
    assert!(notice.is_some_and(|note| note.contains("capture incomplete")));
    Ok(())
}

#[test]
fn raw_budget_includes_notice_but_keeps_it_out_of_text() -> TestResult {
    let body = "x".repeat(524_287);
    let entry = LogEntry::from_cleaned(log_handle("aaaa000044440002")?, format!("{body}\ny"), 100);
    let page = entry.slice_raw(1, 2)?;
    let note = page
        .truncation_notice
        .ok_or("missing single-line instructions")?;
    assert!(page.text.len() + note.len() <= MAX_SLICE_RESPONSE_BYTES);
    assert!(page.text.is_empty());
    assert!(note.contains("fetch single line 1..=1, then next 2..=2"));
    let single = entry.slice_raw(1, 1)?;
    assert_eq!(single.text, format!("{body}\n"));
    assert_eq!(single.truncation_notice, None);
    assert_eq!(entry.slice_raw(2, 2)?.text, "y\n");

    let prefix = "a\n".repeat(262_144);
    let entry = LogEntry::from_cleaned(log_handle("aaaa000044440003")?, format!("{prefix}z"), 100);
    let page = entry.slice_raw(1, 262_145)?;
    let note = page.truncation_notice.ok_or("missing continuation")?;
    assert!(page.text.len() + note.len() <= MAX_SLICE_RESPONSE_BYTES);
    let next = page.text.lines().count() + 1;
    assert!(note.contains(&format!(", next {next}..=262145")));
    let tail = entry.slice_raw(next, 262_145)?;
    assert_eq!(page.text + &tail.text, format!("{prefix}z\n"));
    Ok(())
}

#[test]
fn newline_matching_classes_cross_a_full_block() -> TestResult {
    let mut store = LogStore::new();
    let handle = log_handle("aaaa000044440004")?;
    let input = "x\n".repeat(16_383) + "A\nB\n";
    let (capture, _) = store_archived(
        &mut store,
        handle.clone(),
        &input,
        4096,
        ReportMode::Plain,
        0,
    )?;
    assert_eq!(capture.block_log.block_count(), 2);
    for pattern in [
        r"A[[:space:]]B",
        r"A[^x]B",
        r"A\p{White_Space}B",
        r"A[\t- ]B",
        r"A\DB",
    ] {
        let hits = store.grep(handle.as_str(), pattern, 10)?;
        assert_eq!(hits.len(), 1, "{pattern}");
        let hit = hits.first().ok_or("missing cross-block hit")?;
        assert_eq!((hit.line_number, hit.text.as_str()), (16_384, "A"));
    }
    Ok(())
}

#[test]
fn even_the_only_block_must_fit_both_caps() {
    for (ram, raw) in [(1, 1), (1, 1024), (1024, 1)] {
        let mut archive = CaptureArchive::with_caps(ram, raw);
        archive.push("x\n");
        let result = archive.finish();
        assert!(result.truncated && result.block_log.is_truncated());
        assert_eq!(result.block_log.total_source_lines(), 1);
        assert_eq!(result.block_log.line_count(), 0);
        assert_eq!(result.block_log.ram_bytes(), 0);
        assert_eq!(result.block_log.raw_bytes(), 0);
        assert!(result.excerpt.is_empty());
    }
    let mut archive = CaptureArchive::with_caps(1024, 2);
    archive.push("x\n");
    let fits = archive.finish();
    assert!(!fits.truncated);
    assert_eq!(fits.excerpt, "x\n");
}
