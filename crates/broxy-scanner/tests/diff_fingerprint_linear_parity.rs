//! Differential parity, property, and linear-time load tests for:
//! - `DiffHunk::added_line_for_span` (`O(log L)` `partition_point` vs baseline `40d33fcb1d21` linear scan)
//! - `find_internal_hosts` (`O(N)` cached host-run cursor vs baseline `40d33fcb1d21` backward scan)

use broxy_scanner::domain::fingerprint::find_fingerprint_spans;
use broxy_scanner::{AddedLine, DetectedSpan, DiffHunk, parse_unified_diff};
use broxy_vault::RefKind;
use proptest::prelude::*;
use std::ops::Range;
use std::time::{Duration, Instant};

const ORACLE_INTERNAL_SUFFIXES: &[&str] = &[
    ".internal",
    ".local",
    ".lan",
    ".corp",
    ".home.arpa",
    ".ts.net",
    ".localdomain",
    ".intranet",
];

/// Verbatim baseline `40d33fcb1d21` linear oracle for `DiffHunk::added_line_for_span`.
fn oracle_added_line_for_span(hunk: &DiffHunk, span: Range<usize>) -> Option<usize> {
    hunk.added_lines
        .iter()
        .find(|line| span.start < line.range.end && line.range.start < span.end)
        .map(|line| line.file_line)
}

/// Verbatim baseline `40d33fcb1d21` code receiver predicate from `domain/lex/field.rs`.
fn oracle_is_code_receiver(ident: &str) -> bool {
    matches!(
        ident,
        "self"
            | "this"
            | "cls"
            | "super"
            | "props"
            | "state"
            | "config"
            | "cfg"
            | "settings"
            | "options"
            | "opts"
            | "env"
            | "req"
            | "res"
            | "ctx"
            | "args"
            | "params"
    )
}

/// Verbatim baseline `40d33fcb1d21` `scan_hostname_left`.
fn oracle_scan_hostname_left(bytes: &[u8], suffix_start: usize) -> usize {
    let mut pos = suffix_start;
    while let Some(&b) = pos.checked_sub(1).and_then(|i| bytes.get(i)) {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' {
            pos -= 1;
        } else {
            break;
        }
    }
    while pos < suffix_start && bytes.get(pos) == Some(&b'.') {
        pos += 1;
    }
    pos
}

/// Verbatim baseline `40d33fcb1d21` `find_internal_hosts`.
fn oracle_find_internal_hosts(text: &str) -> Vec<DetectedSpan> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    for (idx, _) in text.match_indices('.') {
        let rest = bytes.get(idx..).unwrap_or(&[]);
        let matched_len = ORACLE_INTERNAL_SUFFIXES
            .iter()
            .filter(|s| {
                let sb = s.as_bytes();
                rest.len() >= sb.len()
                    && rest
                        .get(..sb.len())
                        .is_some_and(|w| w.eq_ignore_ascii_case(sb))
            })
            .map(|s| s.len())
            .max();
        if let Some(slen) = matched_len {
            let suffix_end = idx + slen;
            let after_ok = match bytes.get(suffix_end) {
                None => true,
                Some(b'.') => bytes
                    .get(suffix_end + 1)
                    .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'-')),
                Some(b) => !(b.is_ascii_alphanumeric() || *b == b'-'),
            };
            if after_ok {
                let host_start = oracle_scan_hostname_left(bytes, idx);
                if host_start < idx {
                    let prev = host_start
                        .checked_sub(1)
                        .and_then(|i| bytes.get(i))
                        .copied();
                    let host_prefix = text.get(host_start..idx).unwrap_or("");
                    let preceded_by_host_marker = matches!(prev, Some(b'/' | b'@'));
                    let is_code_attr = !host_prefix.contains('.')
                        && !preceded_by_host_marker
                        && oracle_is_code_receiver(host_prefix);
                    if !is_code_attr {
                        let context_start = if preceded_by_host_marker {
                            host_start.saturating_sub(1)
                        } else {
                            host_start
                        };
                        out.push(DetectedSpan {
                            start: host_start,
                            end: suffix_end,
                            context_start,
                            kind: RefKind::Env,
                        });
                    }
                }
            }
        }
    }
    out
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

fn build_hunk_from_ranges(ranges: &[(usize, usize)]) -> DiffHunk {
    let added_lines = ranges
        .iter()
        .enumerate()
        .map(|(i, &(start, end))| AddedLine {
            range: start..end,
            hunk_line: i + 1,
            file_line: (i + 1) * 10,
        })
        .collect();
    DiffHunk {
        path: "synthetic.rs".to_string(),
        post_text: String::new(),
        added_lines,
    }
}

#[test]
fn added_line_for_span_edge_cases_match_oracle() {
    let empty_hunk = build_hunk_from_ranges(&[]);
    for (start, end) in [
        (0, 0),
        (0, 1),
        (5, 5),
        (10, 2),
        (0, usize::MAX),
        (usize::MAX, usize::MAX),
    ] {
        assert_eq!(
            empty_hunk.added_line_for_span(start..end),
            oracle_added_line_for_span(&empty_hunk, start..end),
        );
    }

    // Single added line, adjacent added lines, gapped added lines, and empty ranges.
    let layouts: [&[(usize, usize)]; 5] = [
        &[(10, 20)],
        &[(0, 5), (5, 10), (10, 15)],
        &[(5, 10), (20, 25), (40, 45)],
        &[(5, 5), (5, 10)],
        &[(0, 5), (5, 5), (5, 5), (5, 10), (10, 10)],
    ];
    for layout in layouts {
        let hunk = build_hunk_from_ranges(layout);
        let max_coord = layout.iter().map(|&(_, end)| end).max().unwrap_or(0) + 4;
        for start in 0..=max_coord {
            for end in 0..=max_coord {
                assert_eq!(
                    hunk.added_line_for_span(start..end),
                    oracle_added_line_for_span(&hunk, start..end),
                    "mismatch for layout={layout:?} span={start}..{end}",
                );
            }
        }
        for (start, end) in [
            (0, usize::MAX),
            (max_coord, usize::MAX),
            (usize::MAX, usize::MAX),
        ] {
            assert_eq!(
                hunk.added_line_for_span(start..end),
                oracle_added_line_for_span(&hunk, start..end),
            );
        }
    }

    // Real unified diff ending with an empty `+` line (no trailing newline).
    let raw =
        b"diff --git a/f.txt b/f.txt\n--- a/f.txt\n+++ b/f.txt\n@@ -1,1 +1,3 @@\n ctx\n+added\n+";
    let parsed = parse_unified_diff(raw);
    assert_eq!(parsed.hunks.len(), 1);
    let hunk = &parsed.hunks[0];
    assert_eq!(hunk.added_lines.len(), 2);
    assert_eq!(
        hunk.added_lines[1].range.start,
        hunk.added_lines[1].range.end
    );
    for start in 0..=hunk.post_text.len() + 2 {
        for end in 0..=hunk.post_text.len() + 2 {
            assert_eq!(
                hunk.added_line_for_span(start..end),
                oracle_added_line_for_span(hunk, start..end),
                "parsed empty-tail diff mismatch for span={start}..{end}",
            );
        }
    }
}

#[test]
fn find_internal_hosts_edge_cases_match_oracle() {
    let cases = [
        "",
        ".",
        "..",
        "...",
        ".local",
        "..local",
        "a.local",
        "a.local.",
        "a.local..",
        ".local.",
        ".local..local",
        ".local..local..local",
        " .local..local..local",
        "a.local..local..local",
        "a..b.local",
        "...db.internal",
        ".....local.....local",
        "a..local..local",
        "db.internal",
        "svc-1.corp.local",
        "node.tailnet.ts.net",
        "router.home.arpa",
        "host.localdomain",
        "portal.intranet",
        "box.lan",
        "DB.INTERNAL SVC.LOCAL HOST.Home.Arpa NODE.TS.NET",
        "http://svc-1.corp.local:8080/api/v1?x=1",
        "https://db.internal/path#frag",
        "user@db.internal",
        " @db.local",
        " @self.local",
        "/self.local",
        "@self.local",
        "/this.internal",
        "@config.corp",
        "self.local this.internal cls.lan super.corp props.ts.net state.intranet",
        "config.local cfg.internal settings.corp options.lan opts.localdomain env.home.arpa",
        "req.local res.internal ctx.corp args.lan params.ts.net",
        "a.self.local self..local self-1.local myself.local",
        "db.local.a db.local.- db.locala db.local-1 db.local_1",
        "db.local. next.corp, (peer.internal) \"quoted.lan\"",
        "привет.local",
        "приветdb.local",
        "привет..local",
        "привет.local..local",
        "сервер-a.internal/путь",
        "хост: db.корп.local",
        "db.localпривет",
        "αβγ.local..local",
        "тест a.local..local тест",
        "1.2.3.local",
        "0.local",
        "99.internal",
        "123-456.corp",
        "a.local b.internal..internal c.corp..lan.ts.net",
    ];
    for text in cases {
        assert_eq!(
            find_fingerprint_spans(text),
            oracle_find_internal_hosts(text),
            "mismatch on case: {text:?}",
        );
    }

    // Inputs where non-host fingerprint detectors also emit spans before `find_internal_hosts`:
    // verify the trailing `find_internal_hosts` segment matches the baseline oracle verbatim.
    let mixed_cases: [(&str, usize); 5] = [
        ("/home/alice/db.local", 1),
        ("user@db.internal:~/work", 1),
        ("10.0.0.1 db.internal", 1),
        ("10.0.0.1.local", 1),
        ("user@db.LOCAL", 1),
    ];
    for (text, non_host_prefix) in mixed_cases {
        let actual = find_fingerprint_spans(text);
        let expected_hosts = oracle_find_internal_hosts(text);
        assert_eq!(
            actual.len(),
            non_host_prefix + expected_hosts.len(),
            "unexpected span count on mixed case {text:?}: {actual:?}",
        );
        assert_eq!(
            &actual[non_host_prefix..],
            expected_hosts.as_slice(),
            "host span tail mismatch on mixed case {text:?}",
        );
    }
}

fn sorted_non_overlapping_ranges() -> impl Strategy<Value = Vec<(usize, usize)>> {
    prop::collection::vec((0usize..=10, 0usize..=12), 0..=48).prop_map(|steps| {
        let mut cursor = 0usize;
        let mut out = Vec::with_capacity(steps.len());
        for (gap, len) in steps {
            cursor += gap;
            let start = cursor;
            cursor += len;
            out.push((start, cursor));
        }
        out
    })
}

fn adversarial_host_text() -> impl Strategy<Value = String> {
    let token = prop::sample::select(&[
        ".internal",
        ".local",
        ".lan",
        ".corp",
        ".home.arpa",
        ".ts.net",
        ".localdomain",
        ".intranet",
        ".LOCAL",
        ".Internal",
        ".TS.NET",
        ".",
        "..",
        "...",
        "a",
        "x",
        "db",
        "svc-1",
        "-",
        "n0",
        "b9",
        "self",
        "this",
        "config",
        "settings",
        "ctx",
        "env",
        " ",
        "\n",
        "/",
        " @",
        ":8080",
        "?",
        ",",
        "(",
        ")",
        "_",
        "привет",
        "я",
        "Ω",
    ]);
    prop::collection::vec(token, 0..=36).prop_map(|parts| parts.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn proptest_added_line_for_span_parity_synthetic(
        ranges in sorted_non_overlapping_ranges(),
        queries in prop::collection::vec((0usize..=520, 0usize..=520), 1..=32),
    ) {
        let hunk = build_hunk_from_ranges(&ranges);
        for (start, end) in queries {
            prop_assert_eq!(
                hunk.added_line_for_span(start..end),
                oracle_added_line_for_span(&hunk, start..end),
            );
        }
    }

    #[test]
    fn proptest_added_line_for_span_parity_parsed_diff(
        ops in prop::collection::vec((0u8..3, "[a-z0-9_]{0,12}"), 1..=40),
        trailing_nl in any::<bool>(),
        queries in prop::collection::vec((0usize..=400, 0usize..=400), 1..=24),
    ) {
        let old_count = ops.iter().filter(|(kind, _)| *kind != 1).count();
        let new_count = ops.iter().filter(|(kind, _)| *kind != 2).count();
        let mut raw = format!(
            "diff --git a/p.rs b/p.rs\n--- a/p.rs\n+++ b/p.rs\n@@ -1,{old_count} +1,{new_count} @@\n"
        );
        for (idx, (kind, body)) in ops.iter().enumerate() {
            let prefix = match kind {
                0 => ' ',
                1 => '+',
                _ => '-',
            };
            raw.push(prefix);
            raw.push_str(body);
            if idx + 1 < ops.len() || trailing_nl {
                raw.push('\n');
            }
        }
        let parsed = parse_unified_diff(raw.as_bytes());
        for hunk in &parsed.hunks {
            for &(start, end) in &queries {
                prop_assert_eq!(
                    hunk.added_line_for_span(start..end),
                    oracle_added_line_for_span(hunk, start..end),
                );
            }
        }
    }

    #[test]
    fn proptest_find_internal_hosts_parity(text in adversarial_host_text()) {
        prop_assert_eq!(
            find_fingerprint_spans(&text),
            oracle_find_internal_hosts(&text),
        );
    }

    #[test]
    fn proptest_find_internal_hosts_url_and_marker_parity(
        scheme in prop::sample::select(&["", "http://", "https://", "ssh://user@", " @", "/"]),
        lead_dots in 0usize..=4,
        prefix in prop::sample::select(&["", "a", "self", "db-1", "a..b", "привет", "приветdb"]),
        chain in prop::collection::vec(
            prop::sample::select(&[".local", ".internal", ".corp", ".ts.net", "..local", "..internal", "."]),
            1..=8,
        ),
        tail in prop::sample::select(&["", ".", "..", ":8080/api", "/v1", "?k=1", " ", "x", "-1", "_ok", "привет"]),
    ) {
        let mut text = String::new();
        text.push_str(scheme);
        for _ in 0..lead_dots {
            text.push('.');
        }
        text.push_str(prefix);
        for part in chain {
            text.push_str(part);
        }
        text.push_str(tail);
        prop_assert_eq!(
            find_fingerprint_spans(&text),
            oracle_find_internal_hosts(&text),
        );
    }
}

#[test]
fn load_large_diff_hunk_10k_lines_5k_queries_parity_and_linear_time() {
    // 10,000 total post-image lines: alternating context (` `) and added (`+`) lines,
    // plus an extra block so added_lines has 5,000 non-adjacent entries (10,000 lines in hunk).
    const TOTAL_LINES: usize = 10_000;
    const QUERY_COUNT: usize = 5_000;
    let mut diff = format!(
        "diff --git a/big.rs b/big.rs\n--- a/big.rs\n+++ b/big.rs\n@@ -1,5000 +1,{TOTAL_LINES} @@\n"
    );
    for idx in 0..TOTAL_LINES {
        if idx % 2 == 0 {
            diff.push_str(&format!(" ctx_line_{idx:05}\n"));
        } else {
            diff.push_str(&format!("+add_line_{idx:05}\n"));
        }
    }
    let parsed = parse_unified_diff(diff.as_bytes());
    assert_eq!(parsed.hunks.len(), 1);
    let hunk = &parsed.hunks[0];
    assert_eq!(hunk.added_lines.len(), TOTAL_LINES / 2);

    // Every line in `post_text` is exactly 15 bytes: `"ctx_line_00000\n"` / `"add_line_00001\n"`.
    const LINE_LEN: usize = 15;
    assert_eq!(hunk.post_text.len(), TOTAL_LINES * LINE_LEN);

    let queries: Vec<(Range<usize>, Option<usize>)> = (0..QUERY_COUNT)
        .map(|q| {
            let line_idx = (q * 2) % TOTAL_LINES;
            match q % 5 {
                // Inside added line `line_idx + 1` (1-based file_line = line_idx + 2).
                0 => {
                    let start = (line_idx + 1) * LINE_LEN + 2;
                    (start..start + 6, Some(line_idx + 2))
                }
                // Strictly inside untouched context line `line_idx`.
                1 => {
                    let start = line_idx * LINE_LEN + 1;
                    (start..start + 10, None)
                }
                // Spanning context `line_idx` into added `line_idx + 1`.
                2 => {
                    let start = line_idx * LINE_LEN + 10;
                    (start..start + 10, Some(line_idx + 2))
                }
                // Empty span at exact boundary between context and added line -> None.
                3 => {
                    let boundary = (line_idx + 1) * LINE_LEN;
                    (boundary..boundary, None)
                }
                // Empty span strictly inside added line -> matches that added line.
                _ => {
                    let mid = (line_idx + 1) * LINE_LEN + 7;
                    (mid..mid, Some(line_idx + 2))
                }
            }
        })
        .collect();

    let started = Instant::now();
    for (span, expected) in &queries {
        assert_eq!(hunk.added_line_for_span(span.clone()), *expected);
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "5,000 O(log L) queries on 10,000-line hunk took too long: {elapsed:?}",
    );

    // Cross-check a broad slice of queries directly against the verbatim linear oracle.
    for (span, _) in queries.iter().step_by(17) {
        assert_eq!(
            hunk.added_line_for_span(span.clone()),
            oracle_added_line_for_span(hunk, span.clone()),
        );
    }
}

#[test]
fn load_50kib_repeated_internal_hosts_parity_and_linear_time() {
    // 1. Exact prompt shape: `"a.local.".repeat(6_000)` (~48 KiB) + >50 KiB variant (`6_500`).
    let single_tail_50k = "a.local.".repeat(6_500);
    assert!(single_tail_50k.len() >= 50 * 1024);

    // 2. Pathological `O(N²)` backward-scan shape: `"a.local..local..local..."` (>50 KiB).
    let local_chain_count = 7_500usize;
    let local_chain_50k = format!("a{}", ".local.".repeat(local_chain_count));
    assert!(local_chain_50k.len() >= 50 * 1024);

    // 3. Pathological `O(N²)` `.internal` chain: `"x.internal..internal..."` (>50 KiB).
    let internal_chain_count = 5_200usize;
    let internal_chain_50k = format!("x{}", ".internal.".repeat(internal_chain_count));
    assert!(internal_chain_50k.len() >= 50 * 1024);

    // 4. Long dot-free prefix + `.local.` chain (exercises `is_code_receiver` short-circuit).
    let prefix_len = 25_000usize;
    let suffix_chain_count = 3_800usize;
    let long_prefix_50k = format!(
        "{}{}",
        "a".repeat(prefix_len),
        ".local.".repeat(suffix_chain_count),
    );
    assert!(long_prefix_50k.len() >= 50 * 1024);

    // 5. Leading-dot chain `".local..local..."` (exercises `AllDots -> At(1)` state transition).
    let leading_dot_count = 7_500usize;
    let leading_dot_50k = ".local.".repeat(leading_dot_count);
    assert!(leading_dot_50k.len() >= 50 * 1024);

    // First verify exact oracle parity on medium-sized twins of all 5 shapes.
    for medium in [
        "a.local.".repeat(200),
        format!("a{}", ".local.".repeat(200)),
        format!("x{}", ".internal.".repeat(200)),
        format!("{}{}", "a".repeat(400), ".local.".repeat(150)),
        ".local.".repeat(200),
    ] {
        assert_eq!(
            find_fingerprint_spans(&medium),
            oracle_find_internal_hosts(&medium),
        );
    }

    let started = Instant::now();
    let spans_1 = find_fingerprint_spans(&single_tail_50k);
    let spans_2 = find_fingerprint_spans(&local_chain_50k);
    let spans_3 = find_fingerprint_spans(&internal_chain_50k);
    let spans_4 = find_fingerprint_spans(&long_prefix_50k);
    let spans_5 = find_fingerprint_spans(&leading_dot_50k);
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "50 KiB internal-host scans must run in linear time, took {elapsed:?}",
    );

    // 100% exact verification of every span across all 5 load fixtures.
    assert_eq!(
        spans_1,
        vec![DetectedSpan {
            start: 0,
            end: single_tail_50k.len() - 1,
            context_start: 0,
            kind: RefKind::Env,
        }],
    );
    assert_eq!(spans_1, oracle_find_internal_hosts(&single_tail_50k));

    let expected_2: Vec<DetectedSpan> = (0..local_chain_count)
        .map(|k| DetectedSpan {
            start: 0,
            end: 7 + 7 * k,
            context_start: 0,
            kind: RefKind::Env,
        })
        .collect();
    assert_eq!(spans_2, expected_2);

    let expected_3: Vec<DetectedSpan> = (0..internal_chain_count)
        .map(|k| DetectedSpan {
            start: 0,
            end: 10 + 10 * k,
            context_start: 0,
            kind: RefKind::Env,
        })
        .collect();
    assert_eq!(spans_3, expected_3);

    let expected_4: Vec<DetectedSpan> = (0..suffix_chain_count)
        .map(|k| DetectedSpan {
            start: 0,
            end: prefix_len + 6 + 7 * k,
            context_start: 0,
            kind: RefKind::Env,
        })
        .collect();
    assert_eq!(spans_4, expected_4);

    let expected_5: Vec<DetectedSpan> = (1..leading_dot_count)
        .map(|k| DetectedSpan {
            start: 1,
            end: 6 + 7 * k,
            context_start: 1,
            kind: RefKind::Env,
        })
        .collect();
    assert_eq!(spans_5, expected_5);
}
