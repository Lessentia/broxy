//! Oracle parity and linear-scaling regression tests for store facts extraction and `--from` paging.
use std::num::NonZeroUsize;

use broxy_logzoom::{
    ByteBudget, Context, ExitOutcome, FactKey, FactLimit, FactQuery, FieldName, LogStore,
    LogView, LogZoomError, RawSlice, RedactedTranscript, ReportMode, TranscriptCapture,
    ViewFormat, domain::window::LineMap, facts_from_view_page,
};
use broxy_vault::{RefHandle, RefKind};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const LOG_KEY: &str = "log_cafe";

fn store_with(text: &str, jumps: Vec<(usize, usize)>) -> Result<LogStore> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let capture = RedactedTranscript {
        capture: TranscriptCapture::Combined(text.into()),
        outcome: ExitOutcome::Success,
        truncated: !jumps.is_empty(),
    };
    let line_count = text.split_inclusive('\n').count();
    let map = LineMap::new(jumps, line_count)?;
    capture.report_partial(map, 0, Some((&mut store, handle, 0)), ReportMode::Plain);
    Ok(store)
}

fn log_handle_str() -> Result<String> {
    Ok(RefHandle::build(RefKind::Log, "cafe", b"log")?
        .as_str()
        .to_owned())
}

fn make_fact_query(
    key: &str,
    fields: &[&str],
    from: usize,
    context: usize,
    limit: usize,
) -> Result<FactQuery> {
    let fk = FactKey::try_from(key)?;
    let fns = fields
        .iter()
        .map(|name| FieldName::try_from(*name))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(FactQuery::try_new(
        fk,
        fns,
        Some(FactLimit::try_from(limit)?),
        NonZeroUsize::new(from),
        Some(Context::try_from(context)?),
        Some(ByteBudget::try_from(262_144)?),
    )?)
}

fn numbered_page(lines: &[String]) -> RawSlice {
    let mut text = String::new();
    for (idx, line) in lines.iter().enumerate() {
        text.push_str(&format!("{}: {line}\n", idx + 1));
    }
    RawSlice {
        text,
        truncation_notice: None,
    }
}

fn build_pretty_object(
    id: &str,
    status: &str,
    total_lines: usize,
    with_escape: bool,
    id_in_middle: bool,
) -> Vec<String> {
    let mut out = Vec::with_capacity(total_lines);
    out.push("{".to_owned());
    let filler_count = total_lines.saturating_sub(4);
    let mid = filler_count / 2;
    if !id_in_middle {
        out.push(format!("  \"id\": \"{id}\","));
    }
    for idx in 0..filler_count {
        if id_in_middle && idx == mid {
            out.push(format!("  \"id\": \"{id}\","));
        }
        if with_escape && idx == mid {
            out.push(format!("  \"path_{idx}\": \"C:\\\\logs\\\\item_{idx}\","));
        } else {
            out.push(format!("  \"pad_{idx}\": \"val_{idx}\","));
        }
    }
    if id_in_middle && filler_count == 0 {
        out.push(format!("  \"id\": \"{id}\","));
    }
    out.push(format!("  \"status\": \"{status}\""));
    out.push("}".to_owned());
    out
}

/// Exact pre-optimization quadratic oracle for `extract_trailing_json`.
fn oracle_extract_trailing_json(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Some(("", trimmed));
    }
    let last_byte = trimmed.as_bytes().last().copied()?;
    if !matches!(last_byte, b'}' | b']') {
        return None;
    }
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let prev = idx.checked_sub(1).and_then(|i| bytes.get(i).copied());
            if prev.is_none_or(|p| {
                p.is_ascii_whitespace() || matches!(p, b'=' | b':' | b',' | b';' | b'|')
            }) {
                in_quote = Some(b);
            }
            continue;
        }
        let expected_close = match b {
            b'{' => b'}',
            b'[' => b']',
            _ => continue,
        };
        if expected_close == last_byte
            && idx > 0
            && bytes.get(idx - 1).is_some_and(u8::is_ascii_whitespace)
        {
            let tail = line.get(idx..)?.trim_end();
            if oracle_balanced_json_end(tail) == Some(tail.len()) {
                let prefix = line.get(..idx)?.trim_end();
                return Some((prefix, tail));
            }
        }
    }
    None
}

fn oracle_balanced_json_end(slice: &str) -> Option<usize> {
    let mut braces = 0usize;
    let mut brackets = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut opened = false;
    for (idx, b) in slice.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                opened = true;
                braces += 1;
            }
            b'[' => {
                opened = true;
                brackets += 1;
            }
            b'}' => {
                braces = braces.checked_sub(1)?;
                if opened && braces == 0 && brackets == 0 {
                    return Some(idx + 1);
                }
            }
            b']' => {
                brackets = brackets.checked_sub(1)?;
                if opened && braces == 0 && brackets == 0 {
                    return Some(idx + 1);
                }
            }
            _ => {}
        }
    }
    None
}

#[test]
fn multiline_json_facts_parity_sizes_escapes_and_nested_arrays() -> Result {
    let handle = log_handle_str()?;

    // 1. Mixed pretty-printed JSON objects (16..=128 lines), back-to-back without blank lines,
    //    with matching, non-matching, backslash-noise, `\uXXXX` unicode-escaped key, and nested arrays.
    for size in [16usize, 32, 60, 64, 96, 128] {
        for id_in_middle in [false, true] {
            let mut lines = Vec::new();
            lines.extend(build_pretty_object("other-1", "noise_plain", size, false, id_in_middle));
            lines.extend(build_pretty_object("other-2", "noise_bs", size, true, id_in_middle));
            let match_start = lines.len() + 1;
            lines.extend(build_pretty_object("ord-42", "hit_plain", size, false, id_in_middle));
            let unicode_start = lines.len() + 1;
            lines.extend(build_pretty_object(
                r"\u006frd-42",
                "hit_unicode",
                size,
                false,
                id_in_middle,
            ));

            // Direct page test exercises framing/caching over all rows directly.
            let page = numbered_page(&lines);
            let q = make_fact_query("ord-42", &["status"], 1, 32, 50)?;
            let out = facts_from_view_page(&handle, &q, &page)?;

            assert!(
                out.text.contains(&format!("{match_start}: [id=ord-42] status=hit_plain")),
                "size={size} mid={id_in_middle} missing plain match: {:?}",
                out.text
            );
            assert!(
                out.text.contains(&format!("{unicode_start}: [id=ord-42] status=hit_unicode")),
                "size={size} mid={id_in_middle} missing unicode-escaped match: {:?}",
                out.text
            );
            assert!(!out.text.contains("noise_plain"));
            assert!(!out.text.contains("noise_bs"));
            if size <= 64 || id_in_middle {
                assert_eq!(
                    out.text.lines().count(),
                    2,
                    "size={size} mid={id_in_middle}: {:?}",
                    out.text
                );
            } else {
                // When the block exceeds the single-sided framing span (64) and the literal key
                // sits on row `start + 1`, that early row emits an incomplete hit before a middle
                // row frames the full block — matching original framing semantics identically.
                assert!(
                    out.text.contains(&format!(
                        "{}: [id=ord-42] (no requested fields) [incomplete block]",
                        match_start + 1
                    )),
                    "size={size} missing early incomplete hit: {:?}",
                    out.text
                );
                assert_eq!(out.text.lines().count(), 3, "size={size}: {:?}", out.text);
            }

            // Store + IPC parity check.
            let raw_text = format!("{}\n", lines.join("\n"));
            let mut store = store_with(&raw_text, vec![])?;
            let direct = store.facts_at(LOG_KEY, &q, 1)?;
            let wire = store.view_at(LOG_KEY, q.daemon_view()?, 1)?;
            let via_ipc = facts_from_view_page(&handle, &q, &wire)?;
            assert_eq!(direct, via_ipc, "size={size} mid={id_in_middle} store/ipc mismatch");
        }
    }

    // 2. Nested arrays of objects + mid-block `--from` + escaped quote keys + invalid/clipped blocks.
    let nested_lines: Vec<String> = [
        "[",
        "  {",
        r#"    "id": "noise-a","#,
        r#"    "status": "wrong_a""#,
        "  },",
        "  {",
        r#"    "id": "ord-42","#,
        r#"    "items": ["#,
        r#"      {"k": 1},"#,
        r#"      {"k": 2}"#,
        "    ],",
        r#"    "status": "nested_ok""#,
        "  }",
        "]",
        "{",
        r#"  "id": "ord-42","#,
        r#"  "status": "second_ok""#,
        "}",
        "{",
        r#"  "id": "ord-42""#,
        r#"  "broken": true"#,
        "}",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    let nested_page = numbered_page(&nested_lines);
    let q_all = make_fact_query("ord-42", &["status"], 1, 16, 50)?;
    let nested_out = facts_from_view_page(&handle, &q_all, &nested_page)?;
    assert!(nested_out.text.contains("1: [id=ord-42] status=nested_ok (@12)"));
    assert!(nested_out.text.contains("15: [id=ord-42] status=second_ok (@17)"));
    assert!(nested_out.text.contains("20: [id=ord-42] (no requested fields) [incomplete block]"));
    assert!(!nested_out.text.contains("wrong_a"));

    // Mid-object `--from` inside the nested array still frames `1..=14` as a single unit.
    let q_mid = make_fact_query("ord-42", &["status"], 7, 16, 50)?;
    let mid_out = facts_from_view_page(&handle, &q_mid, &nested_page)?;
    assert!(mid_out.text.contains("1: [id=ord-42] status=nested_ok (@12)"));
    assert!(mid_out.text.contains("15: [id=ord-42] status=second_ok (@17)"));

    // 3. Large batch of 60-line pretty-printed objects (12,000 lines) exercises linear framing/prefilter.
    let mut big_lines = Vec::with_capacity(12_000);
    for block in 0..200usize {
        if block % 50 == 25 {
            big_lines.extend(build_pretty_object(
                "ord-42",
                &format!("ok_{block}"),
                60,
                false,
                false,
            ));
        } else {
            big_lines.extend(build_pretty_object(
                &format!("noise-{block}"),
                "skip",
                60,
                block.is_multiple_of(7),
                false,
            ));
        }
    }
    let big_page = numbered_page(&big_lines);
    let big_q = make_fact_query("ord-42", &["status"], 1, 32, 50)?;
    let big_out = facts_from_view_page(&handle, &big_q, &big_page)?;
    assert_eq!(big_out.text.lines().count(), 4, "{:?}", big_out.text);
    for expected in ["status=ok_25", "status=ok_75", "status=ok_125", "status=ok_175"] {
        assert!(big_out.text.contains(expected), "{:?}", big_out.text);
    }
    Ok(())
}

#[test]
fn trailing_json_oracle_combinations_and_pathological_line() -> Result {
    let handle = log_handle_str()?;
    let q = make_fact_query("k1", &["status"], 1, 0, 50)?;

    // Build hundreds of adversarial lines combining prefixes, quotes, escapes, and bracket patterns.
    let prefixes = [
        "INFO",
        "2026-12-27T01:02:03Z INFO",
        "msg=\"closed\"",
        "msg=\"unclosed",
        "msg='unclosed",
        "don't",
        "x\"mid",
        "a {foo\"hello",
        "a {foo\\\"bar\"",
        "a {foo\\\\\"",
        "a { \"unclosed",
        "a [b [c",
        "a { { {",
        "a {x}",
        "a {\"x\":1}",
        "a {\"x\":\"{\"}",
        "a {\"x\":\"\\\"}\"}",
        "a {\"x\":\"\\\\\"}",
        "a [ ]",
        "a {[}]",
        "a { ][}",
        "a {{[}]}",
        "a {} \"\"",
        "id=k1 status=from_prefix",
        "id=other",
    ];
    let tails = [
        r#"{"id":"k1","status":"from_json"}"#,
        r#"{"id":"k1","note":"a\"b","status":"from_json"}"#,
        r#"{"id":"k1","note":"a\\","status":"from_json"}"#,
        r#"{"id":"k1","note":"a\\\"b","status":"from_json"}"#,
        r#"{"id":"k1","note":"{ [ } ]","status":"from_json"}"#,
        r#"[{"id":"k1","status":"from_json"}]"#,
        r#"{"other":"z","status":"from_json"}"#,
        r#"{"id":"k1","status":"from_json"}   "#,
        r#"{"id":"k1","status":"bad""#,
        r#"{"id":"k1","status":"from_json"}]"#,
        r#"{ [} ]}"#,
    ];

    let mut checked = 0usize;
    for prefix in prefixes {
        for tail in tails {
            for sep in [" ", "\t"] {
                let line = format!("{prefix}{sep}{tail}");
                let oracle = oracle_extract_trailing_json(&line);
                let oracle_valid_json = oracle.and_then(|(p, t)| {
                    serde_json::from_str::<serde_json::Value>(t)
                        .ok()
                        .filter(|v| {
                            p.is_empty()
                                || v.is_object()
                                || v.as_array()
                                    .is_some_and(|arr| arr.iter().any(serde_json::Value::is_object))
                        })
                        .map(|v| (p, v))
                });

                let page = numbered_page(std::slice::from_ref(&line));
                let out = facts_from_view_page(&handle, &q, &page)?;

                match oracle_valid_json {
                    Some((p, val)) => {
                        let json_matches_k1 = val.get("id").and_then(serde_json::Value::as_str)
                            == Some("k1")
                            || val.as_array().is_some_and(|arr| {
                                arr.iter().any(|item| {
                                    item.get("id").and_then(serde_json::Value::as_str) == Some("k1")
                                })
                            });
                        if json_matches_k1 {
                            if p.contains("id=other") {
                                assert!(
                                    out.text.contains("[conflicting prefix]"),
                                    "line={line:?} out={out:?}"
                                );
                            } else {
                                assert!(
                                    out.text.contains("status=from_json"),
                                    "oracle matched trailing JSON but facts missed: line={line:?} out={out:?}"
                                );
                            }
                        } else if p.contains("id=k1 status=from_prefix") {
                            assert!(
                                out.text.contains("status=from_prefix")
                                    && !out.text.contains("status=from_json"),
                                "sealed prefix mismatch: line={line:?} out={out:?}"
                            );
                        } else {
                            assert!(
                                out.text.is_empty(),
                                "non-matching trailing JSON produced hit: line={line:?} out={out:?}"
                            );
                        }
                    }
                    None => {
                        // When trailing JSON does NOT split cleanly, `from_json` must never be
                        // projected from a valid JSON object record on an unclosed-quote/broken line.
                        if line.starts_with("msg=\"unclosed") || line.starts_with("msg='unclosed") {
                            assert!(
                                !out.text.contains("status=from_json"),
                                "unclosed quote leaked trailing JSON: line={line:?} out={out:?}"
                            );
                        }
                        if tail.ends_with("}]") {
                            assert!(
                                !out.text.contains("status=from_json"),
                                "mismatched close parsed as JSON: line={line:?} out={out:?}"
                            );
                        }
                    }
                }
                checked += 1;
            }
        }
    }
    assert!(checked >= 500);

    // Verify exact distinction on tricky unpaired-quote cases where `extract_trailing_json`
    // MUST match the original left-to-right outer-quote semantics.
    let tricky_accept = r#"a {foo"hello { "id": "k1", "status": "ok_midquote" }"#;
    assert_eq!(
        oracle_extract_trailing_json(tricky_accept),
        Some(("a {foo\"hello", r#"{ "id": "k1", "status": "ok_midquote" }"#))
    );
    let tricky_out = facts_from_view_page(&handle, &q, &numbered_page(&[tricky_accept.to_owned()]))?;
    assert!(
        tricky_out.text.contains("status=ok_midquote"),
        "{tricky_out:?}"
    );

    let tricky_reject = r#"msg="unclosed {"id":"k1","status":"should_not_parse"}"#;
    assert_eq!(oracle_extract_trailing_json(tricky_reject), None);
    let reject_out = facts_from_view_page(&handle, &q, &numbered_page(&[tricky_reject.to_owned()]))?;
    assert!(
        !reject_out.text.contains("status=should_not_parse"),
        "{reject_out:?}"
    );

    // Pathological 32 KiB+ lines that were O(L^2) before: must run in linear time and match oracle.
    let patho_unbalanced = format!("INFO {}]", "[a ".repeat(11_000));
    assert!(patho_unbalanced.len() > 32_768);
    let patho_out = facts_from_view_page(&handle, &q, &numbered_page(&[patho_unbalanced]))?;
    assert!(patho_out.text.is_empty(), "{patho_out:?}");

    let patho_trailing_hit = format!(
        "INFO {}{{\"id\":\"k1\",\"status\":\"fast_ok\"}}",
        "{ ".repeat(16_384)
    );
    assert!(patho_trailing_hit.len() > 32_768);
    let hit_out = facts_from_view_page(&handle, &q, &numbered_page(&[patho_trailing_hit]))?;
    assert!(
        hit_out.text.contains("status=fast_ok"),
        "pathological 32 KiB trailing JSON missed: {hit_out:?}"
    );

    let patho_brackets_hit = format!(
        "INFO {}[{{\"id\":\"k1\",\"status\":\"arr_ok\"}}]",
        "[ ".repeat(16_384)
    );
    assert!(patho_brackets_hit.len() > 32_768);
    let arr_out = facts_from_view_page(&handle, &q, &numbered_page(&[patho_brackets_hit]))?;
    assert!(
        arr_out.text.contains("status=arr_ok"),
        "pathological 32 KiB trailing array missed: {arr_out:?}"
    );
    Ok(())
}

fn run_grep_view(
    store: &mut LogStore,
    pattern: &str,
    limit: usize,
    from: usize,
    context: usize,
    output: ViewFormat,
) -> Result<RawSlice> {
    Ok(store.view_at(
        LOG_KEY,
        LogView::Grep {
            pattern: pattern.to_owned(),
            max_matches: limit,
            from: NonZeroUsize::new(from).ok_or("nonzero from")?,
            context: Context::try_from(context)?,
            output,
        },
        1,
    )?)
}

fn parse_numbered_rows(text: &str) -> Vec<(usize, String)> {
    text.lines()
        .filter_map(|line| {
            let (n, body) = line.split_once(": ")?;
            Some((n.parse::<usize>().ok()?, body.to_owned()))
        })
        .collect()
}

fn extract_next_from(notice: Option<&str>) -> Option<usize> {
    let (_, tail) = notice?.split_once("--from ")?;
    let digits_end = tail.bytes().take_while(u8::is_ascii_digit).count();
    tail.get(..digits_end)?.parse().ok()
}

#[test]
fn grep_page_from_parity_literal_anchors_multiline_and_gaps() -> Result {
    let text = concat!(
        "hdr needle\n",
        "BEGIN\n",
        "MID\n",
        "END\n",
        "mid needle\n",
        "BEGIN\n",
        "END\n",
        "tail\n",
        "needle end\n",
        "\n",
        "final needle\n",
    );
    // Test both contiguous log and gapped LineMap (including a gap before line 1 and two mid gaps).
    let jump_cases: &[&[(usize, usize)]] = &[
        &[],
        &[(5, 10), (9, 30)],
        &[(1, 5), (5, 15), (9, 40)],
    ];

    let patterns = [
        "needle",
        "(?m)^needle",
        "(?m)needle$",
        "(?m)^BEGIN$",
        "(?m)^$",
        "^hdr",
        r"\Ahdr",
        r"(?m)^BEGIN\n(?:MID\n)?END$",
        r"hdr|BEGIN\nMID\nEND",
    ];

    for &jumps in jump_cases {
        let mut store = store_with(text, jumps.to_vec())?;
        let line_count = text.split_inclusive('\n').count();
        let retained_end = line_count + jumps.last().map_or(0, |&(_, skip)| skip);

        // Invalid regex MUST still return InvalidPattern even when `from` is well past EOF.
        for bad_from in [1usize, retained_end, retained_end + 100] {
            let view = LogView::Grep {
                pattern: "broken[".to_owned(),
                max_matches: 10,
                from: NonZeroUsize::new(bad_from).ok_or("nonzero from")?,
                context: Context::try_from(0)?,
                output: ViewFormat::Raw,
            };
            let err = store.view_at(LOG_KEY, view, 1);
            assert!(
                matches!(err, Err(LogZoomError::InvalidPattern(_))),
                "expected InvalidPattern at from={bad_from}, got {err:?}"
            );
        }

        let big_budget = ViewFormat::Numbered(ByteBudget::try_from(262_144)?);

        for pattern in patterns {
            // Collect exact baseline from `from = 1` with `context = 0` and unbounded limit.
            let full_c0 = run_grep_view(&mut store, pattern, 100, 1, 0, big_budget)?;
            let full_rows = parse_numbered_rows(&full_c0.text);

            // Check every `from` from 1 through `retained_end + 3`, covering:
            // start, middle, inside every gap, match start, inside multiline match, EOF, past EOF.
            let mut probe_froms: Vec<usize> = (1..=retained_end.min(60)).collect();
            for &(_, skip) in jumps {
                probe_froms.push(skip);
                probe_froms.push(skip + 1);
            }
            probe_froms.push(retained_end);
            probe_froms.push(retained_end + 1);
            probe_froms.push(retained_end + 50);
            probe_froms.sort_unstable();
            probe_froms.dedup();

            // Determine start line of each match hit via limit=1 pagination from `from = 1`.
            let mut hit_windows = Vec::new();
            let mut cursor = 1usize;
            loop {
                let page = run_grep_view(&mut store, pattern, 1, cursor, 0, big_budget)?;
                let rows = parse_numbered_rows(&page.text);
                if let Some(&(first_line, _)) = rows.first() {
                    hit_windows.push((first_line, rows));
                }
                match extract_next_from(page.truncation_notice.as_deref()) {
                    Some(next_from) => {
                        assert!(next_from > cursor, "pagination did not advance for {pattern}");
                        cursor = next_from;
                    }
                    None => break,
                }
            }

            // Reassembling limit=1 pages must match the single-pass `from = 1` rows verbatim!
            let mut merged_from_pages: Vec<(usize, String)> = Vec::new();
            for (_, rows) in &hit_windows {
                for row in rows {
                    if merged_from_pages.last().is_none_or(|prev| prev.0 < row.0) {
                        merged_from_pages.push(row.clone());
                    }
                }
            }
            assert_eq!(
                merged_from_pages, full_rows,
                "limit=1 pagination diverged from from=1 for pattern={pattern:?} jumps={jumps:?}"
            );

            // For every probe `from`, `grep_page(from)` at context=0 must return the exact
            // tail of `hit_windows` whose match start line is `>= from`.
            for from in probe_froms {
                let actual = run_grep_view(&mut store, pattern, 100, from, 0, big_budget)?;
                let actual_rows = parse_numbered_rows(&actual.text);
                let mut expected_rows: Vec<(usize, String)> = Vec::new();
                for (start_line, rows) in &hit_windows {
                    if *start_line >= from {
                        for row in rows {
                            if expected_rows.last().is_none_or(|prev| prev.0 < row.0) {
                                expected_rows.push(row.clone());
                            }
                        }
                    }
                }
                assert_eq!(
                    actual_rows, expected_rows,
                    "from={from} diverged for pattern={pattern:?} jumps={jumps:?}"
                );
            }
        }
    }

    // Empty log and no-trailing-newline log edge cases.
    let mut empty_store = store_with("", vec![])?;
    for pat in ["needle", "(?m)^$", ""] {
        for from in [1usize, 2, 10] {
            let page = run_grep_view(&mut empty_store, pat, 10, from, 1, ViewFormat::Raw)?;
            assert!(page.text.is_empty(), "empty log pat={pat:?} from={from}");
        }
    }

    let mut no_nl_store = store_with("alpha\nbeta", vec![])?;
    let page_from_2 = run_grep_view(
        &mut no_nl_store,
        "(?m)^beta$",
        10,
        2,
        0,
        ViewFormat::Numbered(ByteBudget::try_from(128)?),
    )?;
    assert_eq!(page_from_2.text, "2: beta\n");
    let page_from_3 = run_grep_view(
        &mut no_nl_store,
        "(?m)^beta$",
        10,
        3,
        0,
        ViewFormat::Numbered(ByteBudget::try_from(128)?),
    )?;
    assert!(page_from_3.text.is_empty());

    // Context lines before `from` inside the same retained segment stay visible and stop at gaps.
    let mut ctx_store = store_with("before_gap\npre\nhit\npost\n", vec![(2, 10)])?;
    let ctx_page = run_grep_view(
        &mut ctx_store,
        "hit",
        10,
        13,
        2,
        ViewFormat::Numbered(ByteBudget::try_from(256)?),
    )?;
    assert_eq!(ctx_page.text, "12: pre\n13: hit\n14: post\n");

    // High-coordinate jump near `usize::MAX` must never overflow when seeking `--from`.
    let mut high_store = store_with("a\nb\nhit_prev\nhit_last\n", vec![(3, usize::MAX - 4)])?;
    let last_page = run_grep_view(
        &mut high_store,
        "hit_",
        10,
        usize::MAX,
        0,
        ViewFormat::Numbered(ByteBudget::try_from(128)?),
    )?;
    assert_eq!(last_page.text, format!("{}: hit_last\n", usize::MAX));

    // Large pagination test (10,000 lines, 500 hits, 50 pages of limit=10) verifies O(log N + page)
    // pagination parity for both literal and `(?m)^` regex paths.
    let mut large = String::with_capacity(240_000);
    for idx in 1..=10_000usize {
        if idx.is_multiple_of(20) {
            large.push_str(&format!("MATCH_LINE_{idx}\n"));
        } else {
            large.push_str(&format!("filler_row_{idx}\n"));
        }
    }
    let mut big_store = store_with(&large, vec![])?;
    let budget = ViewFormat::Numbered(ByteBudget::try_from(262_144)?);
    for pat in ["MATCH_LINE_", "(?m)^MATCH_LINE_"] {
        let mut all_paginated = Vec::new();
        let mut from = 1usize;
        let mut pages = 0usize;
        loop {
            let page = run_grep_view(&mut big_store, pat, 10, from, 0, budget)?;
            all_paginated.extend(parse_numbered_rows(&page.text));
            pages += 1;
            match extract_next_from(page.truncation_notice.as_deref()) {
                Some(next) => from = next,
                None => break,
            }
        }
        assert_eq!(pages, 50);
        assert_eq!(all_paginated.len(), 500);
        assert_eq!(all_paginated.first().map(|(n, _)| *n), Some(20));
        assert_eq!(all_paginated.last().map(|(n, _)| *n), Some(10_000));
    }

    // End-to-end `facts_at` pagination with `--from` exercises `daemon_pattern` through `search`.
    let mut facts_log = String::with_capacity(60_000);
    for idx in 1..=2_000usize {
        if idx.is_multiple_of(200) {
            facts_log.push_str(&format!("event ord-99 status=step_{idx}\n"));
        } else {
            facts_log.push_str(&format!("event other-{idx} status=skip\n"));
        }
    }
    let mut facts_store = store_with(&facts_log, vec![])?;
    let mut fact_from = 1usize;
    let mut fact_lines = Vec::new();
    loop {
        let fq = make_fact_query("ord-99", &["status"], fact_from, 2, 3)?;
        let page = facts_store.facts_at(LOG_KEY, &fq, 1)?;
        fact_lines.extend(page.text.lines().map(ToOwned::to_owned));
        match extract_next_from(page.truncation_notice.as_deref()) {
            Some(next) => {
                assert!(next > fact_from);
                fact_from = next;
            }
            None => break,
        }
    }
    assert_eq!(fact_lines.len(), 10, "{fact_lines:?}");
    assert!(fact_lines.first().is_some_and(|s| s.contains("status=step_200")));
    assert!(fact_lines.last().is_some_and(|s| s.contains("status=step_2000")));
    Ok(())
}
