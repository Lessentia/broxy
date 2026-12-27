//! Oracle parity and linear-scaling regression tests for store facts extraction and `--from` paging.
use std::num::NonZeroUsize;

use broxy_logzoom::{
    ByteBudget, Context, ExitOutcome, FactKey, FactLimit, FactQuery, FieldName, LogStore, LogView,
    LogZoomError, RawSlice, RedactedTranscript, ReportMode, TranscriptCapture, ViewFormat,
    domain::window::LineMap, facts_from_view_page,
};
use broxy_vault::{RefHandle, RefKind};
use regex_automata::{Input, meta::Regex};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const LOG_KEY: &str = "log_cafe";

fn store_with_meta(
    text: &str,
    jumps: Vec<(usize, usize)>,
    truncated: bool,
    omitted_lines: usize,
) -> Result<LogStore> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let capture = RedactedTranscript {
        capture: TranscriptCapture::Combined(text.into()),
        outcome: ExitOutcome::Success,
        truncated: truncated || !jumps.is_empty(),
    };
    let line_count = text.split_inclusive('\n').count();
    let map = LineMap::new(jumps, line_count)?;
    capture.report_partial(
        map,
        omitted_lines,
        Some((&mut store, handle, 0)),
        ReportMode::Plain,
    );
    Ok(store)
}

fn store_with(text: &str, jumps: Vec<(usize, usize)>) -> Result<LogStore> {
    store_with_meta(text, jumps, false, 0)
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
            lines.extend(build_pretty_object(
                "other-1",
                "noise_plain",
                size,
                false,
                id_in_middle,
            ));
            lines.extend(build_pretty_object(
                "other-2",
                "noise_bs",
                size,
                true,
                id_in_middle,
            ));
            let match_start = lines.len() + 1;
            lines.extend(build_pretty_object(
                "ord-42",
                "hit_plain",
                size,
                false,
                id_in_middle,
            ));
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
                out.text
                    .contains(&format!("{match_start}: [id=ord-42] status=hit_plain")),
                "size={size} mid={id_in_middle} missing plain match: {:?}",
                out.text
            );
            assert!(
                out.text
                    .contains(&format!("{unicode_start}: [id=ord-42] status=hit_unicode")),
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
            assert_eq!(
                direct, via_ipc,
                "size={size} mid={id_in_middle} store/ipc mismatch"
            );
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
    assert!(
        nested_out
            .text
            .contains("1: [id=ord-42] status=nested_ok (@12)")
    );
    assert!(
        nested_out
            .text
            .contains("15: [id=ord-42] status=second_ok (@17)")
    );
    assert!(
        nested_out
            .text
            .contains("20: [id=ord-42] (no requested fields) [incomplete block]")
    );
    assert!(!nested_out.text.contains("wrong_a"));

    // Mid-object `--from` inside the nested array still frames `1..=14` as a single unit.
    let q_mid = make_fact_query("ord-42", &["status"], 7, 16, 50)?;
    let mid_out = facts_from_view_page(&handle, &q_mid, &nested_page)?;
    assert!(
        mid_out
            .text
            .contains("1: [id=ord-42] status=nested_ok (@12)")
    );
    assert!(
        mid_out
            .text
            .contains("15: [id=ord-42] status=second_ok (@17)")
    );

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
    for expected in [
        "status=ok_25",
        "status=ok_75",
        "status=ok_125",
        "status=ok_175",
    ] {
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
        Some((
            "a {foo\"hello",
            r#"{ "id": "k1", "status": "ok_midquote" }"#
        ))
    );
    let tricky_out =
        facts_from_view_page(&handle, &q, &numbered_page(&[tricky_accept.to_owned()]))?;
    assert!(
        tricky_out.text.contains("status=ok_midquote"),
        "{tricky_out:?}"
    );

    let tricky_reject = r#"msg="unclosed {"id":"k1","status":"should_not_parse"}"#;
    assert_eq!(oracle_extract_trailing_json(tricky_reject), None);
    let reject_out =
        facts_from_view_page(&handle, &q, &numbered_page(&[tricky_reject.to_owned()]))?;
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
    let jump_cases: &[&[(usize, usize)]] = &[&[], &[(5, 10), (9, 30)], &[(1, 5), (5, 15), (9, 40)]];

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
                        assert!(
                            next_from > cursor,
                            "pagination did not advance for {pattern}"
                        );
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
    assert!(
        fact_lines
            .first()
            .is_some_and(|s| s.contains("status=step_200"))
    );
    assert!(
        fact_lines
            .last()
            .is_some_and(|s| s.contains("status=step_2000"))
    );
    Ok(())
}

struct OracleMap<'a> {
    jumps: &'a [(usize, usize)],
}

impl OracleMap<'_> {
    fn skipped(&self, n: usize) -> usize {
        self.jumps
            .get(..n)
            .and_then(<[_]>::last)
            .map_or(0, |&(_, skip)| skip)
    }

    fn source(&self, row: usize) -> usize {
        let n = self.jumps.partition_point(|&(at, _)| at <= row);
        row.saturating_add(self.skipped(n))
    }

    fn segment_ends(&self, rows: usize) -> Vec<usize> {
        self.jumps
            .iter()
            .map(|&(at, _)| at - 1)
            .chain(std::iter::once(rows))
            .collect()
    }

    fn neighbors(&self, first: usize, last: usize, radius: usize, count: usize) -> (usize, usize) {
        let n = self.jumps.partition_point(|&(at, _)| at <= first);
        let left = self
            .jumps
            .get(..n)
            .and_then(<[_]>::last)
            .map_or(1, |&(at, _)| at);
        let right = self.jumps.get(n).map_or(count, |&(at, _)| at - 1);
        (
            first.saturating_sub(radius).max(left),
            last.saturating_add(radius).min(right),
        )
    }
}

struct OracleDoc<'a> {
    cleaned: &'a str,
    jumps: &'a [(usize, usize)],
    truncated: bool,
    omitted_lines: usize,
    handle: &'a str,
}

struct OracleGrep<'a> {
    pattern: &'a str,
    limit: usize,
    from: usize,
    context: usize,
    output: ViewFormat,
}

/// Exact `40d33fc` baseline `grep_page` oracle (always scans from byte 0 and filters `hit < from`),
/// returning the full `RawSlice` (`text` + `truncation_notice`) for byte-for-byte parity checks.
fn oracle_40d33fc_grep_page(doc: &OracleDoc<'_>, q: &OracleGrep<'_>) -> Result<RawSlice> {
    let mut line_starts = Vec::new();
    let mut offset = 0usize;
    for row in doc.cleaned.split_inclusive('\n') {
        line_starts.push(offset);
        offset += row.len();
    }
    let line_count = line_starts.len();
    let map = OracleMap { jumps: doc.jumps };
    let row_of = |at: usize| line_starts.partition_point(|&s| s <= at);
    let rows_slice = |first: usize, last: usize| -> &str {
        let off = |index: usize| line_starts.get(index).copied().unwrap_or(doc.cleaned.len());
        doc.cleaned.get(off(first - 1)..off(last)).unwrap_or("")
    };

    let mut notes = Vec::new();
    if doc.omitted_lines > 0 {
        let unit = if doc.omitted_lines == 1 {
            "line"
        } else {
            "lines"
        };
        notes.push(format!(
            "partial log: omitted {} malformed private JSON {unit}",
            doc.omitted_lines
        ));
    }
    if doc.truncated || !doc.jumps.is_empty() || map.source(line_count) > line_count {
        notes.push("capture incomplete: searched retained lines only".to_owned());
    }

    let mut text = String::new();
    let mut seen = 0usize;
    let mut next = 1usize;
    let mut incomplete_window = false;
    let mut visit = |first: usize, last: usize| -> bool {
        let hit = map.source(first);
        if hit < q.from {
            return true;
        }
        if incomplete_window || seen == q.limit {
            let mode = match q.output {
                ViewFormat::Raw => "--raw".to_owned(),
                ViewFormat::Numbered(budget) => format!("--max-bytes {}", budget.get()),
            };
            let reason = if incomplete_window {
                "more matches"
            } else {
                "match limit"
            };
            notes.push(format!(
                "{reason}, reuse pattern: broxy log grep --from {hit} -C {} {mode} --limit {} -- '{}' \"$pattern\"",
                q.context,
                q.limit.max(1),
                doc.handle,
            ));
            return false;
        }
        seen += 1;
        let (left, right) = map.neighbors(first, last, q.context, line_count);
        for r in left.max(next)..=right {
            let body = rows_slice(r, r).trim_end_matches(['\r', '\n']);
            let fits = match q.output {
                ViewFormat::Raw => {
                    text.push_str(body);
                    text.push('\n');
                    true
                }
                ViewFormat::Numbered(budget) => {
                    let prefix = format!("{}: ", map.source(r));
                    if prefix.len() + body.len() + 1 > budget.get().saturating_sub(text.len()) {
                        false
                    } else {
                        text.push_str(&prefix);
                        text.push_str(body);
                        text.push('\n');
                        true
                    }
                }
            };
            if !fits {
                let n = map.source(r);
                let end = map.source(right);
                let mode = match q.output {
                    ViewFormat::Numbered(budget) if n < end => {
                        format!("--max-bytes {}", budget.get())
                    }
                    ViewFormat::Raw | ViewFormat::Numbered(_) => "--raw".to_owned(),
                };
                notes.push(format!(
                    "byte limit at line {n} (match {hit}), next: broxy log slice {mode} '{}' {n}..{end}",
                    doc.handle,
                ));
                incomplete_window = true;
                return true;
            }
            next = r + 1;
        }
        true
    };

    let mut pending: Option<(usize, usize)> = None;
    let mut accept = |start: usize, end: usize| -> bool {
        let line = row_of(start);
        if line == 0 {
            return true;
        }
        let last = row_of(end.saturating_sub(1).max(start));
        if let Some((first, furthest)) = &mut pending
            && *first == line
        {
            *furthest = (*furthest).max(last);
            return true;
        }
        pending
            .replace((line, last))
            .is_none_or(|(a, b)| visit(a, b))
    };

    let mut stopped = false;
    if !q.pattern.is_empty()
        && !q
            .pattern
            .bytes()
            .any(|b| b"\n\r\\.+*?()|[]{}^$".contains(&b))
    {
        for (at, matched) in doc.cleaned.match_indices(q.pattern) {
            if !accept(at, at + matched.len()) {
                stopped = true;
                break;
            }
        }
    } else {
        let regex = Regex::new(q.pattern)?;
        let mut start = 0usize;
        for stop in map.segment_ends(line_count) {
            let end = line_starts.get(stop).copied().unwrap_or(doc.cleaned.len());
            let input = Input::new(doc.cleaned).span(start..end);
            for hit in regex.find_iter(input) {
                if hit.start() == end && end < doc.cleaned.len() {
                    break;
                }
                if !accept(hit.start(), hit.end()) {
                    stopped = true;
                    break;
                }
            }
            if stopped {
                break;
            }
            start = end;
        }
    }
    if !stopped && let Some((first, last)) = pending {
        visit(first, last);
    }
    Ok(RawSlice {
        text,
        truncation_notice: (!notes.is_empty()).then(|| notes.join(" | ")),
    })
}

#[test]
fn regex_from_preserves_earlier_segment_non_overlapping_match_explicit() -> Result {
    let mut store = store_with("a\nb\nc\n", vec![])?;
    let expected = RawSlice {
        text: String::new(),
        truncation_notice: None,
    };
    let numbered = ViewFormat::Numbered(ByteBudget::try_from(4096)?);
    for output in [ViewFormat::Raw, numbered] {
        let res_ab_or_b = run_grep_view(&mut store, r"a\nb|b", 20, 2, 0, output)?;
        assert_eq!(
            res_ab_or_b, expected,
            "r\"a\\nb|b\" at from=2 must be empty (consumed by line-1 match)"
        );
        let res_ab_or_bc = run_grep_view(&mut store, r"a\nb|b\nc", 20, 2, 0, output)?;
        assert_eq!(
            res_ab_or_bc, expected,
            "r\"a\\nb|b\\nc\" at from=2 must be empty (consumed by line-1 match)"
        );
    }
    Ok(())
}

#[test]
fn grep_page_full_raw_slice_parity_against_40d33fc_oracle() -> Result {
    let handle = log_handle_str()?;
    let text = "a\nb\nc\nword b word\nfoo bar\nb\n\na\nb\nc\n";
    let anchor_patterns = [
        "b",
        "word",
        "missing_lit",
        r"a\nb|b",
        r"a\nb|b\nc",
        r"(?s)a.*b|b",
        "^a",
        "^b",
        "c$",
        "b$",
        "(?m)^b",
        "(?m)b$",
        "(?m)^$",
        r"\Aa",
        r"\Ab",
        r"c\n\z",
        r"\bb\b",
        "",
    ];

    struct DocConfig {
        jumps: &'static [(usize, usize)],
        truncated: bool,
        omitted: usize,
    }
    let doc_configs = [
        DocConfig {
            jumps: &[],
            truncated: false,
            omitted: 0,
        },
        DocConfig {
            jumps: &[],
            truncated: true,
            omitted: 1,
        },
        DocConfig {
            jumps: &[(4, 10), (8, 25)],
            truncated: true,
            omitted: 3,
        },
        DocConfig {
            jumps: &[(1, 5), (5, 15)],
            truncated: false,
            omitted: 0,
        },
    ];

    let tight_budget = ViewFormat::Numbered(ByteBudget::try_from(24)?);
    let wide_budget = ViewFormat::Numbered(ByteBudget::try_from(4096)?);
    let all_formats = [ViewFormat::Raw, tight_budget, wide_budget];
    let compact_formats = [tight_budget, wide_budget];

    for cfg in &doc_configs {
        let (jumps, truncated, omitted) = (cfg.jumps, cfg.truncated, cfg.omitted);
        let mut store = store_with_meta(text, jumps.to_vec(), truncated, omitted)?;
        let doc = OracleDoc {
            cleaned: text,
            jumps,
            truncated,
            omitted_lines: omitted,
            handle: &handle,
        };
        let line_count = text.split_inclusive('\n').count();
        let retained_end = line_count + jumps.last().map_or(0, |&(_, skip)| skip);
        let froms = [
            1usize,
            2,
            3,
            5,
            retained_end,
            retained_end + 1,
            retained_end + 50,
        ];
        let full_matrix_patterns = ["b", r"a\nb|b", r"a\nb|b\nc", "(?m)^b", "(?m)^$", ""];

        for pattern in anchor_patterns {
            let (contexts, limits, fmts): (&[usize], &[usize], &[ViewFormat]) =
                if full_matrix_patterns.contains(&pattern) {
                    (&[0, 1, 2], &[1, 2, 20], &all_formats)
                } else {
                    (&[0, 1], &[2, 20], &compact_formats)
                };
            for &from in &froms {
                for &context in contexts {
                    for &limit in limits {
                        for &output in fmts {
                            let actual =
                                run_grep_view(&mut store, pattern, limit, from, context, output)?;
                            let expected = oracle_40d33fc_grep_page(
                                &doc,
                                &OracleGrep {
                                    pattern,
                                    limit,
                                    from,
                                    context,
                                    output,
                                },
                            )?;
                            assert_eq!(
                                actual, expected,
                                "RawSlice mismatch: pat={pattern:?} jumps={jumps:?} trunc={truncated} omit={omitted} from={from} C={context} lim={limit}"
                            );
                        }
                    }
                }
            }
        }

        // Real paginated walk following `--from N` hints from `truncation_notice`.
        for pattern in ["b", r"a\nb|b", "(?m)^b"] {
            for &output in &all_formats {
                let mut cursor = 1usize;
                for _ in 0..32 {
                    let actual = run_grep_view(&mut store, pattern, 2, cursor, 1, output)?;
                    let expected = oracle_40d33fc_grep_page(
                        &doc,
                        &OracleGrep {
                            pattern,
                            limit: 2,
                            from: cursor,
                            context: 1,
                            output,
                        },
                    )?;
                    assert_eq!(
                        actual, expected,
                        "paged RawSlice mismatch pat={pattern:?} cursor={cursor}"
                    );
                    match extract_next_from(actual.truncation_notice.as_deref()) {
                        Some(next) => {
                            assert!(next > cursor);
                            cursor = next;
                        }
                        None => break,
                    }
                }
            }
        }

        // Past-EOF check for plain literal, valid regex, and invalid regex.
        let past_eof = retained_end + 200;
        let expected_empty = oracle_40d33fc_grep_page(
            &doc,
            &OracleGrep {
                pattern: "b",
                limit: 10,
                from: past_eof,
                context: 1,
                output: ViewFormat::Numbered(ByteBudget::try_from(4096)?),
            },
        )?;
        assert!(expected_empty.text.is_empty());
        assert_eq!(
            run_grep_view(
                &mut store,
                "b",
                10,
                past_eof,
                1,
                ViewFormat::Numbered(ByteBudget::try_from(4096)?),
            )?,
            expected_empty
        );
        assert_eq!(
            run_grep_view(
                &mut store,
                r"a\nb|b",
                10,
                past_eof,
                1,
                ViewFormat::Numbered(ByteBudget::try_from(4096)?),
            )?,
            expected_empty
        );
        let bad_view = LogView::Grep {
            pattern: "unclosed(".to_owned(),
            max_matches: 10,
            from: NonZeroUsize::new(past_eof).ok_or("nonzero from")?,
            context: Context::try_from(0)?,
            output: ViewFormat::Raw,
        };
        assert!(matches!(
            store.view_at(LOG_KEY, bad_view, 1),
            Err(LogZoomError::InvalidPattern(_))
        ));
    }

    // Plain literal on the tail of a large 20,000-line log: verify all 20 tail lines and exact
    // `truncation_notice` across full-page, multi-page, and byte-limited queries.
    let mut big_log = String::with_capacity(420_000);
    for idx in 1..=20_000usize {
        if idx > 19_980 {
            big_log.push_str(&format!("TAIL_HIT line={idx}\n"));
        } else {
            big_log.push_str(&format!("filler row={idx}\n"));
        }
    }
    let mut tail_store = store_with_meta(&big_log, vec![], false, 2)?;
    let tail_doc = OracleDoc {
        cleaned: &big_log,
        jumps: &[],
        truncated: false,
        omitted_lines: 2,
        handle: &handle,
    };

    // Single page retrieving all 20 tail lines directly from `--from 19981`.
    let full_budget = ViewFormat::Numbered(ByteBudget::try_from(4096)?);
    let all_20 = run_grep_view(&mut tail_store, "TAIL_HIT", 20, 19_981, 0, full_budget)?;
    let expected_all_20 = oracle_40d33fc_grep_page(
        &tail_doc,
        &OracleGrep {
            pattern: "TAIL_HIT",
            limit: 20,
            from: 19_981,
            context: 0,
            output: full_budget,
        },
    )?;
    assert_eq!(all_20, expected_all_20);
    let parsed_20 = parse_numbered_rows(&all_20.text);
    assert_eq!(parsed_20.len(), 20);
    for (offset, (line_no, body)) in parsed_20.iter().enumerate() {
        let expected_line = 19_981 + offset;
        assert_eq!(*line_no, expected_line);
        assert_eq!(body, &format!("TAIL_HIT line={expected_line}"));
    }
    assert_eq!(
        all_20.truncation_notice.as_deref(),
        Some("partial log: omitted 2 malformed private JSON lines")
    );

    // Multi-page and tight byte-budget pagination on the same 20 tail lines.
    for (limit, output) in [
        (7usize, full_budget),
        (20usize, ViewFormat::Numbered(ByteBudget::try_from(120)?)),
        (8usize, ViewFormat::Raw),
    ] {
        let mut cursor = 19_981usize;
        let mut collected = Vec::new();
        for _ in 0..10 {
            let actual = run_grep_view(&mut tail_store, "TAIL_HIT", limit, cursor, 0, output)?;
            let expected = oracle_40d33fc_grep_page(
                &tail_doc,
                &OracleGrep {
                    pattern: "TAIL_HIT",
                    limit,
                    from: cursor,
                    context: 0,
                    output,
                },
            )?;
            assert_eq!(actual, expected, "tail literal mismatch cursor={cursor}");
            collected.extend(actual.text.lines().map(ToOwned::to_owned));
            match extract_next_from(actual.truncation_notice.as_deref()) {
                Some(next) => {
                    assert!(next > cursor);
                    cursor = next;
                }
                None => break,
            }
        }
        if matches!(output, ViewFormat::Raw) || limit == 7 {
            assert_eq!(collected.len(), 20, "limit={limit}");
        }
    }
    Ok(())
}
