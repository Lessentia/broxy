//! Differential parity and linear-scaling regressions for KV role scanning and identity claims.
use std::time::Instant;

use broxy_logzoom::{
    ExitOutcome, FactKey, FactQuery, FieldName, LogStore, RawSlice, RedactedTranscript, ReportMode,
    TranscriptCapture, domain::window::LineMap, facts_from_view_page,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const LOG_KEY: &str = "log_cafe";
const MAX_FIELD_IDENT_BYTES: usize = 64;
const MAX_FIELD_VALUE_BYTES: usize = 256;

fn store_with(text: &str) -> Result<LogStore> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let capture = RedactedTranscript {
        capture: TranscriptCapture::Combined(text.into()),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    let map = LineMap::new(vec![], text.lines().count())?;
    capture.report_partial(map, 0, Some((&mut store, handle, 0)), ReportMode::Plain);
    Ok(store)
}

fn build_query(key: &str, fields: &[&str]) -> Result<FactQuery> {
    let fk = FactKey::try_from(key)?;
    let parsed = fields
        .iter()
        .map(|f| FieldName::try_from(*f))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(FactQuery::try_new(fk, parsed, None, None, None, None)?)
}

fn run_both(store: &mut LogStore, query: &FactQuery) -> Result<RawSlice> {
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log")?;
    let direct = store.facts_at(LOG_KEY, query, 1)?;
    let wire = store.view_at(LOG_KEY, query.daemon_view()?, 1)?;
    let via_ipc = facts_from_view_page(handle.as_str(), query, &wire)?;
    assert_eq!(direct, via_ipc, "direct facts_at and IPC path must match");
    Ok(direct)
}

/// Exact baseline (`40d33fcb1d21`) `is_field_ident` predicate.
fn ref_is_field_ident(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_FIELD_IDENT_BYTES
        && raw
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !raw.bytes().all(|b| b.is_ascii_digit())
}

/// Exact baseline (`40d33fcb1d21`) `next_token_starts_field` oracle.
fn ref_next_token_starts_field(rest: &str) -> bool {
    let trimmed = rest.trim_start();
    let head = trimmed.split_whitespace().next().unwrap_or_default();
    if let Some((lhs, rhs)) = head.split_once('=') {
        return ref_is_field_ident(lhs) && !rhs.is_empty();
    }
    if let Some(lhs) = head.strip_suffix(':') {
        return ref_is_field_ident(lhs);
    }
    if let Some((lhs, rhs)) = head.split_once(':') {
        return ref_is_field_ident(lhs) && !rhs.is_empty() && !rhs.starts_with(['/', ':']);
    }
    let after_tok = trimmed.get(head.len()..).unwrap_or("").trim_start();
    ref_is_field_ident(head) && after_tok.starts_with('=')
}

/// Exact baseline (`40d33fcb1d21`) multi-word unquoted value scanner for `msg: <slice>`.
fn ref_scan_multiword_value(slice: &str) -> &str {
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut paren = 0usize;
    let mut quote: Option<(char, bool)> = None;
    let mut prev_ch: Option<char> = None;

    for (pos, ch) in slice.char_indices() {
        if let Some((q, escaped)) = quote {
            quote = if escaped {
                Some((q, false))
            } else if ch == '\\' {
                Some((q, true))
            } else if ch == q {
                None
            } else {
                Some((q, false))
            };
            prev_ch = Some(ch);
            continue;
        }
        let in_container = brace > 0 || bracket > 0 || paren > 0;
        let starts_quote = match ch {
            '"' => in_container || prev_ch.is_none_or(|p| !p.is_alphanumeric()),
            '\'' => prev_ch.is_none_or(|p| !p.is_alphanumeric()),
            _ => false,
        };
        if starts_quote {
            quote = Some((ch, false));
            prev_ch = Some(ch);
            continue;
        }
        match ch {
            '{' => brace += 1,
            '[' => bracket += 1,
            '(' => paren += 1,
            '}' if brace > 0 => brace -= 1,
            ']' if bracket > 0 => bracket -= 1,
            ')' if paren > 0 => paren -= 1,
            _ if !in_container => {
                let stop = matches!(ch, ',' | ';' | '|' | '}' | ']' | ')')
                    || (ch.is_whitespace()
                        && ref_next_token_starts_field(slice.get(pos..).unwrap_or("")));
                if stop {
                    return slice.get(..pos).unwrap_or("").trim_end();
                }
            }
            _ => {}
        }
        prev_ch = Some(ch);
    }
    slice.trim_end()
}

fn display_value(raw: &str) -> String {
    if raw.is_empty()
        || raw.contains(['"', '\\'])
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        format!("{raw:?}")
    } else {
        raw.to_owned()
    }
}

fn format_expected_value(raw: &str) -> String {
    if raw.len() <= MAX_FIELD_VALUE_BYTES {
        return display_value(raw);
    }
    let cut = raw.floor_char_boundary(MAX_FIELD_VALUE_BYTES);
    format!("{}…", display_value(raw.get(..cut).unwrap_or("")))
}

#[derive(Debug, PartialEq, Eq)]
enum RefLineOutcome {
    Clean(String),
    Conflicting(String),
    NoMatch,
}

const REF_PRIMARY_IDS: &[&str] = &[
    "id",
    "key",
    "event",
    "proof",
    "record",
    "order",
    "tx",
    "req",
    "job",
    "task",
    "item",
    "case",
    "event_id",
    "proof_id",
    "record_id",
    "order_id",
    "tx_id",
    "job_id",
    "task_id",
    "item_id",
    "case_id",
    "entity_id",
];

const REF_META_IDS: &[&str] = &[
    "trace_id",
    "correlation_id",
    "corr_id",
    "span_id",
    "run_id",
    "request_id",
    "req_id",
    "operation_id",
    "session_id",
    "batch_id",
];

/// Exact baseline (`40d33fcb1d21`) `Vec::contains` identity-claim classifier for `k=v` sequences.
fn ref_classify_kv_claims(pairs: &[(&str, &str)], target: &str) -> RefLineOutcome {
    let mut matched_primary: Option<String> = None;
    let mut matched_primary_keys: Vec<String> = Vec::new();
    let mut matched_meta: Option<String> = None;
    let mut matched_meta_keys: Vec<String> = Vec::new();
    let mut foreign_keys: Vec<String> = Vec::new();
    let mut same_key_conflict = false;
    let mut foreign_owner = false;
    let mut foreign_meta_kv = false;

    for &(k, v) in pairs {
        let norm = k.to_ascii_lowercase();
        let is_primary = REF_PRIMARY_IDS.contains(&norm.as_str());
        let is_meta = REF_META_IDS.contains(&norm.as_str());
        if !is_primary && !is_meta {
            continue;
        }
        if v == target {
            if is_meta {
                if matched_meta.is_none() {
                    matched_meta = Some(format!("{k}={target}"));
                }
                same_key_conflict |= foreign_keys.contains(&norm);
                matched_meta_keys.push(norm);
            } else {
                if matched_primary.is_none() {
                    matched_primary = Some(format!("{k}={target}"));
                }
                same_key_conflict |= foreign_keys.contains(&norm);
                matched_primary_keys.push(norm);
            }
        } else {
            same_key_conflict |=
                matched_primary_keys.contains(&norm) || matched_meta_keys.contains(&norm);
            foreign_keys.push(norm);
            if is_meta {
                foreign_meta_kv = true;
            } else {
                foreign_owner = true;
            }
        }
    }

    if let Some(anchor) = matched_primary {
        if same_key_conflict || foreign_owner {
            return RefLineOutcome::Conflicting(format!("{anchor} [conflicting id]"));
        }
        return RefLineOutcome::Clean(anchor);
    }
    if foreign_owner {
        return RefLineOutcome::NoMatch;
    }
    if let Some(anchor) = matched_meta {
        if same_key_conflict {
            return RefLineOutcome::Conflicting(format!("{anchor} [conflicting id]"));
        }
        return RefLineOutcome::Clean(anchor);
    }
    if foreign_meta_kv {
        return RefLineOutcome::NoMatch;
    }
    if let Some(&(matched_key, _)) = pairs.iter().find(|&&(k, v)| {
        let lower = k.to_ascii_lowercase();
        !REF_PRIMARY_IDS.contains(&lower.as_str())
            && !REF_META_IDS.contains(&lower.as_str())
            && v == target
    }) {
        let lower = matched_key.to_ascii_lowercase();
        let conflicting = pairs
            .iter()
            .any(|&(k, v)| k.to_ascii_lowercase() == lower && v != target);
        return if conflicting {
            RefLineOutcome::Conflicting(format!("{matched_key}={target} [conflicting id]"))
        } else {
            RefLineOutcome::Clean(format!("{matched_key}={target}"))
        };
    }
    RefLineOutcome::NoMatch
}

#[test]
fn differential_parity_kv_whitespace_separators_and_ident_boundaries() -> Result {
    let k63 = "k".repeat(63);
    let k64 = "k".repeat(64);
    let k65 = "k".repeat(65);
    let k64_utf8 = format!("{}é", "a".repeat(62));
    let k65_utf8 = format!("{}é", "a".repeat(63));
    let k_nonident_utf8 = format!("{}€", "a".repeat(63));
    assert_eq!(k64_utf8.len(), 64);
    assert_eq!(k65_utf8.len(), 65);

    let bodies: Vec<String> = vec![
        "ok   \t  status=done".into(),
        "ok\u{00A0}\u{2003}\u{3000}status=done".into(),
        "multi word   val   \t  status: ready".into(),
        "multi word\u{2003}\u{00A0}status:ready".into(),
        "alpha beta   status = spaced_eq".into(),
        "alpha beta   status= trailing_ws_after_eq".into(),
        "alpha beta   http://example.test/a=1   status=done".into(),
        "alpha beta   std::io::Error   status=done".into(),
        "alpha beta   foo:bar:   status=done".into(),
        "alpha beta   foo:bar=1   status=done".into(),
        "alpha beta   foo:bar:baz   status=done".into(),
        "alpha beta   123:456   123=456   123 = 456   status=done".into(),
        "prefix (  inner=1   )   tail   status=done".into(),
        "prefix \"  quoted=1  \"   tail   status=done".into(),
        "trailing spaces only     \t\u{00A0}   ".into(),
        format!("val   {k63}=v63"),
        format!("val   {k64}=v64"),
        format!("val   {k65}=v65"),
        format!("val   {k63}: v63"),
        format!("val   {k64}: v64"),
        format!("val   {k65}: v65"),
        format!("val   {k64} = v64"),
        format!("val   {k65} = v65"),
        format!("val   {k64_utf8}=ok64"),
        format!("val   {k65_utf8}=too_long"),
        format!("val   {k_nonident_utf8}=bad_char"),
        format!("val   {k64}:tail:   status=done"),
        format!("val   {k64}:tail=1   status=done"),
    ];

    let q = build_query("01", &["msg"])?;
    for body in &bodies {
        let expected_raw = ref_scan_multiword_value(body);
        let log = format!("id=01 msg: {body}\n");
        let mut store = store_with(&log)?;
        let actual = run_both(&mut store, &q)?;
        let expected_line = format!("1: [id=01] msg={}\n", format_expected_value(expected_raw));
        assert_eq!(
            actual.text, expected_line,
            "parity mismatch for body={body:?}"
        );
        assert_eq!(
            actual.truncation_notice, None,
            "unexpected notice for body={body:?}"
        );
    }

    // Verify 63/64-byte keys are extracted as fields while 65-byte keys remain inside `msg`.
    for (key, expect_split) in [
        (k63.as_str(), true),
        (k64.as_str(), true),
        (k65.as_str(), false),
        (k64_utf8.as_str(), true),
        (k65_utf8.as_str(), false),
    ] {
        let log = format!("id=01 msg: head   {key}=tail_val\n");
        let mut store = store_with(&log)?;
        let actual = run_both(&mut store, &build_query("01", &["msg", key])?)?;
        if expect_split {
            assert_eq!(actual.text, format!("1: [id=01] msg=head {key}=tail_val\n"));
            assert_eq!(actual.truncation_notice, None);
        } else {
            let expected_msg = format_expected_value(&format!("head   {key}=tail_val"));
            assert_eq!(actual.text, format!("1: [id=01] msg={expected_msg}\n"));
            assert!(
                actual
                    .truncation_notice
                    .as_deref()
                    .is_some_and(|n| n.contains("missing fields: #2")),
                "expected missing field #2 for oversized key len={}",
                key.len()
            );
        }
    }
    Ok(())
}

#[test]
fn differential_parity_identity_claims_matrix() -> Result {
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![("id", "01")],
        vec![("ID", "01"), ("id", "01"), ("order_id", "01")],
        vec![("ID", "01"), ("id", "02")],
        vec![("id", "02"), ("ID", "01")],
        vec![("id", "01"), ("order_id", "02")],
        vec![("order_id", "02"), ("id", "01")],
        vec![("id", "01"), ("trace_id", "02"), ("span_id", "03")],
        vec![("trace_id", "02"), ("span_id", "03"), ("id", "01")],
        vec![("trace_id", "01"), ("span_id", "02"), ("run_id", "03")],
        vec![("trace_id", "01"), ("TRACE_ID", "02")],
        vec![("TRACE_ID", "02"), ("trace_id", "01")],
        vec![("order_id", "02"), ("trace_id", "01")],
        vec![("trace_id", "01"), ("order_id", "02")],
        vec![("trace_id", "02"), ("span_id", "03")],
        vec![("id", "02"), ("order_id", "03")],
    ];

    let q = build_query("01", &["status"])?;
    for pairs in &cases {
        let expected = ref_classify_kv_claims(pairs, "01");
        let mut line = String::new();
        for (k, v) in pairs {
            line.push_str(k);
            line.push('=');
            line.push_str(v);
            line.push(' ');
        }
        line.push_str("status=ok\n");
        let mut store = store_with(&line)?;
        let actual = run_both(&mut store, &q)?;
        match expected {
            RefLineOutcome::Clean(anchor) => {
                assert_eq!(
                    actual.text,
                    format!("1: [{anchor}] status=ok\n"),
                    "line={line:?}"
                );
                assert_eq!(actual.truncation_notice, None, "line={line:?}");
            }
            RefLineOutcome::Conflicting(anchor) => {
                assert_eq!(
                    actual.text,
                    format!("1: [{anchor}] (no requested fields) [incomplete block]\n"),
                    "line={line:?}"
                );
            }
            RefLineOutcome::NoMatch => {
                assert!(
                    actual.text.is_empty(),
                    "expected no match for line={line:?}, got {actual:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn linear_scaling_200kb_whitespace_and_tail_bomb() -> Result {
    let spaces = " ".repeat(100_000);
    let tail_80k = "x".repeat(80_000);

    // 1. 200 KB class line: `msg: ok` + 100k spaces + 80k non-field tail + following `status=done`.
    let bomb_with_field = format!("id=01 msg: ok{spaces}{tail_80k} status=done\n");
    let mut store = store_with(&bomb_with_field)?;
    let q_both = build_query("01", &["msg", "status"])?;
    let start = Instant::now();
    let res = run_both(&mut store, &q_both)?;
    let elapsed_with_tail = start.elapsed();

    assert!(
        res.text.starts_with("1: [id=01] msg=\"ok  "),
        "{}",
        res.text
    );
    assert!(res.text.ends_with(" status=done\n"), "{}", res.text);
    assert!(
        res.truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("long value truncated at line 1")),
        "expected long-value truncation notice: {:?}",
        res.truncation_notice
    );

    // 2. Exact 200 KB line: `msg: ok` + 100k spaces + 99_986 tail bytes (no following field).
    let tail_only = format!("id=01 msg: ok{spaces}{}\n", "y".repeat(99_986));
    assert_eq!(tail_only.len(), 200_000);
    let mut store_tail = store_with(&tail_only)?;
    let q_msg = build_query("01", &["msg"])?;
    let start_tail = Instant::now();
    let res_tail = run_both(&mut store_tail, &q_msg)?;
    let elapsed_tail_only = start_tail.elapsed();
    assert!(
        res_tail.text.starts_with("1: [id=01] msg=\"ok  "),
        "{}",
        res_tail.text
    );

    // 3. 100k whitespace run directly before a valid field (`status=done`) trims `msg` cleanly to `ok`.
    let ws_before_field = format!("id=01 msg: ok{spaces}status=done\n");
    let mut store_ws = store_with(&ws_before_field)?;
    let start_ws = Instant::now();
    let res_ws = run_both(&mut store_ws, &q_both)?;
    let elapsed_ws_field = start_ws.elapsed();
    assert_eq!(res_ws.text, "1: [id=01] msg=ok status=done\n");
    assert_eq!(res_ws.truncation_notice, None);

    assert!(
        elapsed_with_tail.as_millis() < 1500
            && elapsed_tail_only.as_millis() < 1500
            && elapsed_ws_field.as_millis() < 1500,
        "quadratic regression in roles.rs: with_tail={elapsed_with_tail:?}, tail_only={elapsed_tail_only:?}, ws_field={elapsed_ws_field:?}"
    );
    Ok(())
}

#[test]
fn linear_scaling_2000_unique_foreign_ids_in_boundary_claims() -> Result {
    // 1. 2,000 unique foreign meta IDs + own meta match (`trace_id=target`) -> Clean.
    let mut meta_line = String::with_capacity(48_000);
    for i in 0..2_000usize {
        let key = if i % 2 == 0 { "span_id" } else { "run_id" };
        meta_line.push_str(&format!("{key}=f{i:04} "));
    }
    meta_line.push_str("trace_id=target status=clean\n");
    let mut store_meta = store_with(&meta_line)?;
    let q = build_query("target", &["status"])?;
    let t0 = Instant::now();
    let res_meta = run_both(&mut store_meta, &q)?;
    let elapsed_meta = t0.elapsed();
    assert_eq!(res_meta.text, "1: [trace_id=target] status=clean\n");
    assert_eq!(res_meta.truncation_notice, None);

    // 2. 2,000 matching `id=target` + 2,000 foreign `order_id=fNNNN` (worst-case old Vec::contains).
    let mut conflict_line = String::with_capacity(64_000);
    for _ in 0..2_000usize {
        conflict_line.push_str("id=target ");
    }
    for i in 0..2_000usize {
        conflict_line.push_str(&format!("order_id=f{i:04} "));
    }
    conflict_line.push_str("status=blocked\n");
    let mut store_conflict = store_with(&conflict_line)?;
    let t1 = Instant::now();
    let res_conflict = run_both(&mut store_conflict, &q)?;
    let elapsed_conflict = t1.elapsed();
    assert_eq!(
        res_conflict.text,
        "1: [id=target [conflicting id]] (no requested fields) [incomplete block]\n"
    );

    // 3. 2,000 unique `foreign_id=val_NNNN` + `id=target status=ok` -> Clean.
    let mut neutral_line = String::with_capacity(48_000);
    for i in 0..2_000usize {
        neutral_line.push_str(&format!("foreign_id=val_{i:04} "));
    }
    neutral_line.push_str("id=target status=ok\n");
    let mut store_neutral = store_with(&neutral_line)?;
    let t2 = Instant::now();
    let res_neutral = run_both(&mut store_neutral, &q)?;
    let elapsed_neutral = t2.elapsed();
    assert_eq!(res_neutral.text, "1: [id=target] status=ok\n");
    assert_eq!(res_neutral.truncation_notice, None);

    // 4. 2,000 unique foreign `id=fNNNN` + trailing `ID=target` -> same-key conflict.
    let mut same_key_line = String::with_capacity(32_000);
    for i in 0..2_000usize {
        same_key_line.push_str(&format!("id=f{i:04} "));
    }
    same_key_line.push_str("ID=target status=blocked\n");
    let mut store_same = store_with(&same_key_line)?;
    let t3 = Instant::now();
    let res_same = run_both(&mut store_same, &q)?;
    let elapsed_same = t3.elapsed();
    assert_eq!(
        res_same.text,
        "1: [ID=target [conflicting id]] (no requested fields) [incomplete block]\n"
    );

    assert!(
        elapsed_meta.as_millis() < 1500
            && elapsed_conflict.as_millis() < 1500
            && elapsed_neutral.as_millis() < 1500
            && elapsed_same.as_millis() < 1500,
        "quadratic regression in boundary.rs: meta={elapsed_meta:?}, conflict={elapsed_conflict:?}, neutral={elapsed_neutral:?}, same={elapsed_same:?}"
    );
    Ok(())
}

fn ws_run_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![Just(' '), Just('\t'), Just('\u{00A0}'), Just('\u{2003}')],
        1..=6,
    )
    .prop_map(|v| v.into_iter().collect())
}

fn token_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("alpha".to_owned()),
        Just("12345".to_owned()),
        Just("k=1".to_owned()),
        Just("k=".to_owned()),
        Just("k:".to_owned()),
        Just("k:v".to_owned()),
        Just("k:v:".to_owned()),
        Just("k:v=1".to_owned()),
        Just("k::v".to_owned()),
        Just("k:/v".to_owned()),
        Just("=".to_owned()),
        Just(":".to_owned()),
        Just("x".repeat(64)),
        Just("x".repeat(65)),
        Just("x".repeat(64) + "=1"),
        Just("x".repeat(65) + "=1"),
        Just("x".repeat(64) + ":"),
        Just("x".repeat(65) + ":"),
        Just(format!("{}é=1", "a".repeat(62))),
        Just(format!("{}é=1", "a".repeat(63))),
        Just(format!("{}€=1", "a".repeat(63))),
        Just(format!("{}é:", "a".repeat(62))),
        Just(format!("{}é:", "a".repeat(63))),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_multiword_kv_matches_baseline_oracle(
        segments in prop::collection::vec((ws_run_strategy(), token_strategy()), 1..=6),
    ) {
        let mut body = String::from("ok");
        for (ws, tok) in segments {
            body.push_str(&ws);
            body.push_str(&tok);
        }
        let log = format!("id=01 msg: {body}\n");
        let Ok(mut store) = store_with(&log) else {
            return Err(TestCaseError::fail("store_with failed"));
        };
        let Ok(q) = build_query("01", &["msg"]) else {
            return Err(TestCaseError::fail("build_query failed"));
        };
        let Ok(actual) = run_both(&mut store, &q) else {
            return Err(TestCaseError::fail("run_both failed"));
        };
        let expected = if ref_next_token_starts_field(&body) {
            "1: [id=01] (no requested fields)\n".to_owned()
        } else {
            let expected_raw = ref_scan_multiword_value(&body);
            format!("1: [id=01] msg={}\n", format_expected_value(expected_raw))
        };
        prop_assert_eq!(actual.text, expected);
    }

    #[test]
    fn prop_identity_claims_match_baseline_vec_oracle(
        entries in prop::collection::vec(
            (
                prop_oneof![
                    Just("id"),
                    Just("ID"),
                    Just("order_id"),
                    Just("ORDER_ID"),
                    Just("trace_id"),
                    Just("TRACE_ID"),
                    Just("span_id"),
                    Just("custom_k"),
                ],
                prop_oneof![Just("01"), Just("02"), Just("03")],
            ),
            1..=12,
        ),
    ) {
        let expected = ref_classify_kv_claims(&entries, "01");
        let mut line = String::new();
        for (k, v) in &entries {
            line.push_str(k);
            line.push('=');
            line.push_str(v);
            line.push(' ');
        }
        line.push_str("status=ok\n");
        let Ok(mut store) = store_with(&line) else {
            return Err(TestCaseError::fail("store_with failed"));
        };
        let Ok(q) = build_query("01", &["status"]) else {
            return Err(TestCaseError::fail("build_query failed"));
        };
        let Ok(actual) = run_both(&mut store, &q) else {
            return Err(TestCaseError::fail("run_both failed"));
        };
        match expected {
            RefLineOutcome::Clean(anchor) => {
                prop_assert_eq!(actual.text, format!("1: [{anchor}] status=ok\n"));
            }
            RefLineOutcome::Conflicting(anchor) => {
                prop_assert_eq!(
                    actual.text,
                    format!("1: [{anchor}] (no requested fields) [incomplete block]\n")
                );
            }
            RefLineOutcome::NoMatch => {
                prop_assert!(actual.text.is_empty());
            }
        }
    }
}
