//! Differential parity, iterator-ordering, edge-case, and linear-time load tests for
//! `SessionTokenAliaser` against the verbatim `40d33fcb1d21` baseline oracle.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use broxy_proxy::domain::ru_egress::alias_kind_for_ref;
use broxy_proxy::domain::ru_guard::alias_kind_for_ru_entity;
use broxy_proxy::{ProxyError, SessionTokenAliaser};
use broxy_ru_pii::iter_semantic_tokens;
use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, RefHandle, RefKind, iter_handles};
use broxy_wire_opt::AliasKind;
use proptest::prelude::*;

fn wire_handle(body: &str) -> String {
    format!("{HANDLE_PREFIX}{body}{HANDLE_SUFFIX}")
}

fn wire_sem(tag: &str, body: &str) -> String {
    format!("[{tag}:{HANDLE_PREFIX}{body}{HANDLE_SUFFIX}]")
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

/// Verbatim baseline `40d33fcb1d21` `SessionTokenAliaser` used as differential oracle.
#[derive(Debug)]
struct BaselineSessionTokenAliaser {
    next_id: [u32; 6],
    max_entries: usize,
    by_canonical: HashMap<String, String>,
    by_micro: HashMap<String, String>,
}

impl BaselineSessionTokenAliaser {
    fn new() -> Self {
        Self::with_capacity(broxy_proxy::MAX_SESSION_ALIASES)
    }

    fn with_capacity(max_entries: usize) -> Self {
        Self {
            next_id: [0; 6],
            max_entries: max_entries.max(1),
            by_canonical: HashMap::new(),
            by_micro: HashMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.by_micro.len()
    }

    fn is_empty(&self) -> bool {
        self.by_micro.is_empty()
    }

    fn clear_and_zeroize(&mut self) {
        self.next_id = [0; 6];
        self.by_canonical.clear();
        self.by_micro.clear();
    }

    fn encode(&mut self, text: &str) -> Result<String, ProxyError> {
        let mut spans: Vec<(usize, usize, AliasKind, String)> = Vec::new();
        for tok in iter_semantic_tokens(text) {
            spans.push((
                tok.start,
                tok.end,
                alias_kind_for_ru_entity(tok.token.kind()),
                tok.token.as_str().to_owned(),
            ));
        }
        for handle in iter_handles(text) {
            let inside = spans
                .iter()
                .any(|(s, e, _, _)| handle.start >= *s && handle.end <= *e);
            if !inside {
                spans.push((
                    handle.start,
                    handle.end,
                    alias_kind_for_ref(&handle.handle),
                    handle.handle.as_str().to_owned(),
                ));
            }
        }
        spans.sort_by_key(|(start, _, _, _)| *start);

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for (start, end, kind, canonical) in spans {
            if start < cursor {
                continue;
            }
            if let Some(gap) = text.get(cursor..start) {
                self.push_gap_preserving_live(&mut out, gap);
            }
            let right_blocked = text
                .get(end..)
                .and_then(|s| s.as_bytes().first())
                .is_some_and(|b| !oracle_is_right_boundary_byte(*b));
            let left_blocked = out
                .as_bytes()
                .last()
                .is_some_and(|b| !oracle_is_left_boundary_byte(*b));
            if left_blocked || right_blocked {
                out.push_str(&canonical);
            } else {
                let micro = self.assign(kind, canonical)?;
                out.push_str(&micro);
            }
            cursor = end;
        }
        if let Some(tail) = text.get(cursor..) {
            self.push_gap_preserving_live(&mut out, tail);
        }
        Ok(out)
    }

    fn decode(&self, text: &str) -> String {
        self.decode_inner(text, false)
            .unwrap_or_else(|_| text.to_owned())
    }

    fn decode_strict_for_sink(&self, text: &str) -> Result<String, ProxyError> {
        self.decode_inner(text, true)
    }

    fn decode_inner(&self, text: &str, fail_unknown_pii: bool) -> Result<String, ProxyError> {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes.get(i) != Some(&b'@') {
                let len = text
                    .get(i..)
                    .and_then(|s| s.chars().next())
                    .map_or(1, char::len_utf8);
                if let Some(ch) = text.get(i..i + len) {
                    out.push_str(ch);
                }
                i += len;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'@') {
                out.push('@');
                i += 2;
                continue;
            }
            if let Some((consumed, prefix, candidate)) = oracle_parse_bounded_alias_at(text, i) {
                if let Some(canonical) = self.by_micro.get(candidate) {
                    out.push_str(canonical);
                    i += consumed;
                    continue;
                }
                if fail_unknown_pii && prefix != 'H' {
                    return Err(ProxyError::InvalidHttp(
                        "unknown or burned session reference cannot be resolved for sink".into(),
                    ));
                }
            }
            out.push('@');
            i += 1;
        }
        Ok(out)
    }

    fn push_gap_preserving_live(&self, out: &mut String, segment: &str) {
        let bytes = segment.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes.get(i) == Some(&b'@') {
                if let Some((consumed, _, candidate)) = oracle_parse_bounded_alias_at(segment, i)
                    && self.by_micro.contains_key(candidate)
                {
                    out.push_str(candidate);
                    i += consumed;
                    continue;
                }
                out.push_str("@@");
                i += 1;
            } else {
                let len = segment
                    .get(i..)
                    .and_then(|s| s.chars().next())
                    .map_or(1, char::len_utf8);
                if let Some(ch) = segment.get(i..i + len) {
                    out.push_str(ch);
                }
                i += len;
            }
        }
    }

    fn assign(&mut self, kind: AliasKind, canonical: String) -> Result<String, ProxyError> {
        if let Some(existing) = self.by_canonical.get(&canonical) {
            return Ok(existing.clone());
        }
        if self.by_micro.len() >= self.max_entries {
            return Err(ProxyError::InvalidHttp(format!(
                "session alias ledger capacity exceeded (limit={})",
                self.max_entries
            )));
        }
        let slot = match kind {
            AliasKind::Company => 0,
            AliasKind::Proprietor => 1,
            AliasKind::Person => 2,
            AliasKind::Patient => 3,
            AliasKind::BankAccount => 4,
            AliasKind::Hash => 5,
        };
        let next = self
            .next_id
            .get_mut(slot)
            .and_then(|c| {
                let inc = c.checked_add(1)?;
                *c = inc;
                Some(inc)
            })
            .ok_or_else(|| ProxyError::InvalidHttp("session alias counter exhausted".into()))?;
        let micro = format!("@{}{next}", kind.prefix());
        self.by_canonical.insert(canonical.clone(), micro.clone());
        self.by_micro.insert(micro.clone(), canonical);
        Ok(micro)
    }
}

fn oracle_parse_bounded_alias_at(text: &str, start: usize) -> Option<(usize, char, &str)> {
    let bytes = text.as_bytes();
    if start > 0 && !oracle_is_left_boundary_byte(*bytes.get(start - 1)?) {
        return None;
    }
    let rest = text.get(start + 1..)?;
    let prefix = rest.chars().next()?;
    AliasKind::from_prefix(prefix)?;
    let after = rest.get(prefix.len_utf8()..)?;
    let digits = after.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let total = 1 + prefix.len_utf8() + digits;
    let end = start + total;
    if let Some(&next_b) = bytes.get(end)
        && !oracle_is_right_boundary_byte(next_b)
    {
        return None;
    }
    let candidate = text.get(start..end)?;
    Some((total, prefix, candidate))
}

fn oracle_is_left_boundary_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@' | 0x80..=0xFF))
}

fn oracle_is_right_boundary_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | 0x80..=0xFF))
}

fn oracle_result_signature(res: &Result<String, ProxyError>) -> Result<&str, String> {
    match res {
        Ok(s) => Ok(s.as_str()),
        Err(e) => Err(e.to_string()),
    }
}

fn assert_turn_parity(
    actual: &mut SessionTokenAliaser,
    oracle: &mut BaselineSessionTokenAliaser,
    turn: &str,
) {
    let actual_enc = actual.encode(turn);
    let oracle_enc = oracle.encode(turn);
    assert_eq!(
        oracle_result_signature(&actual_enc),
        oracle_result_signature(&oracle_enc),
        "encode mismatch for input: {turn:?}"
    );
    assert_eq!(
        actual.len(),
        oracle.len(),
        "len mismatch for input: {turn:?}"
    );
    assert_eq!(
        actual.is_empty(),
        oracle.is_empty(),
        "is_empty mismatch for input: {turn:?}"
    );

    if let (Ok(a_wire), Ok(o_wire)) = (&actual_enc, &oracle_enc) {
        assert_eq!(
            actual.decode(a_wire),
            oracle.decode(o_wire),
            "decode(encoded) mismatch for input: {turn:?}"
        );
        assert_eq!(
            oracle_result_signature(&actual.decode_strict_for_sink(a_wire)),
            oracle_result_signature(&oracle.decode_strict_for_sink(o_wire)),
            "decode_strict_for_sink(encoded) mismatch for input: {turn:?}"
        );
    }

    assert_eq!(
        actual.decode(turn),
        oracle.decode(turn),
        "decode(raw) mismatch for input: {turn:?}"
    );
    assert_eq!(
        oracle_result_signature(&actual.decode_strict_for_sink(turn)),
        oracle_result_signature(&oracle.decode_strict_for_sink(turn)),
        "decode_strict_for_sink(raw) mismatch for input: {turn:?}"
    );
}

fn assert_iterators_strictly_ordered(text: &str) {
    let sem_spans: Vec<_> = iter_semantic_tokens(text).collect();
    let mut prev_sem_end = 0usize;
    for (idx, span) in sem_spans.iter().enumerate() {
        assert!(span.start < span.end, "empty semantic span: {span:?}");
        assert!(span.end <= text.len(), "semantic span out of bounds");
        assert!(text.is_char_boundary(span.start));
        assert!(text.is_char_boundary(span.end));
        assert_eq!(
            text.get(span.start..span.end),
            Some(span.token.as_str()),
            "semantic slice mismatch"
        );
        if idx > 0 {
            assert!(
                prev_sem_end <= span.start,
                "semantic spans not strictly non-overlapping: prev_end={prev_sem_end}, cur={span:?}"
            );
        }
        prev_sem_end = span.end;
    }

    let handle_spans: Vec<_> = iter_handles(text).collect();
    let mut prev_handle_end = 0usize;
    for (idx, span) in handle_spans.iter().enumerate() {
        assert!(span.start < span.end, "empty handle span: {span:?}");
        assert!(span.end <= text.len(), "handle span out of bounds");
        assert!(text.is_char_boundary(span.start));
        assert!(text.is_char_boundary(span.end));
        assert_eq!(
            text.get(span.start..span.end),
            Some(span.handle.as_str()),
            "handle slice mismatch"
        );
        if idx > 0 {
            assert!(
                prev_handle_end <= span.start,
                "handle spans not strictly non-overlapping: prev_end={prev_handle_end}, cur={span:?}"
            );
        }
        prev_handle_end = span.end;

        for sem in &sem_spans {
            let disjoint = span.end <= sem.start || span.start >= sem.end;
            let enclosed = span.start >= sem.start && span.end <= sem.end;
            assert!(
                disjoint || enclosed,
                "partial overlap between handle {span:?} and semantic token {sem:?}"
            );
        }
    }
}

fn fragment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // Semantic tokens (all alias groups)
        (0u8..4).prop_map(|n| wire_sem("ООО", &format!("org_0000000{n}"))),
        (0u8..3).prop_map(|n| wire_sem("ИП", &format!("org_1000000{n}"))),
        (0u8..4).prop_map(|n| wire_sem("ФизЛицо", &format!("pii_2000000{n}"))),
        (0u8..3).prop_map(|n| wire_sem("Пациент", &format!("pat_3000000{n}"))),
        (0u8..3).prop_map(|n| wire_sem("Р/С", &format!("acc_4000000{n}"))),
        // Bare handles (including passport preview and tainted/clean kinds)
        (0u8..4).prop_map(|n| wire_handle(&format!("sha_5000000{n}"))),
        (0u8..3).prop_map(|n| wire_handle(&format!("sha_6000000{n}|len=64|abcd..ef01"))),
        (0u8..4).prop_map(|n| wire_handle(&format!("pii_7000000{n}"))),
        (0u8..3).prop_map(|n| wire_handle(&format!("org_8000000{n}"))),
        (0u8..2).prop_map(|n| wire_handle(&format!("sec_9000000{n}"))),
        (0u8..2).prop_map(|n| wire_handle(&format!("uuid_a000000{n}"))),
        // Malformed semantic tokens wrapping valid/invalid handles
        Just(wire_sem("ООО", "sha_50000001")),
        Just(format!("[ООО:{}", wire_handle("org_00000001"))),
        Just(format!("[ООО:{} ]", wire_handle("org_00000001"))),
        Just(format!("[{}]", wire_sem("ООО", "org_00000001"))),
        Just(wire_sem("ООО", "org_12")),
        Just(format!(
            "{HANDLE_PREFIX}sha_{}{HANDLE_SUFFIX}",
            wire_handle("sha_50000002")
        )),
        Just("[ООО:".to_owned()),
        Just(format!("{HANDLE_PREFIX}sha_")),
        // Live / unknown / escaped micro-tokens, homoglyphs, and emails
        prop::sample::select(vec![
            "@O1".to_owned(),
            "@O2".to_owned(),
            "@I1".to_owned(),
            "@P1".to_owned(),
            "@P2".to_owned(),
            "@M1".to_owned(),
            "@A1".to_owned(),
            "@H1".to_owned(),
            "@H2".to_owned(),
            "@X9".to_owned(),
            "@O0".to_owned(),
            "@О1".to_owned(),
            "@@О1".to_owned(),
            "@Я1".to_owned(),
            "@🚀1".to_owned(),
            "@P".to_owned(),
            "@".to_owned(),
            "@@".to_owned(),
            "@@@".to_owned(),
            "@@@@".to_owned(),
            "@@O1".to_owned(),
            "@@P1".to_owned(),
            "@@@O1".to_owned(),
            "@@H1".to_owned(),
            "user@P1.example".to_owned(),
            "abc@O1".to_owned(),
            "@P1.example".to_owned(),
            "foo_@O1".to_owned(),
            "@H1-bar".to_owned(),
            "a@b@P1@c".to_owned(),
        ]),
        // Cyrillic, emoji, punctuation, empty, short ASCII
        prop::sample::select(vec![
            "".to_owned(),
            " ".to_owned(),
            "\n".to_owned(),
            "\t".to_owned(),
            ":".to_owned(),
            ",".to_owned(),
            ".".to_owned(),
            "(".to_owned(),
            ")".to_owned(),
            "[".to_owned(),
            "]".to_owned(),
            "a".to_owned(),
            "Я".to_owned(),
            "🚀".to_owned(),
            "🔒".to_owned(),
            "привет".to_owned(),
            "мир".to_owned(),
            "привет@P1мир".to_owned(),
            "🚀@O1🚀".to_owned(),
            "ООО «Вектор» — акт №1".to_owned(),
        ]),
    ]
}

fn turn_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(fragment_strategy(), 0..=14).prop_map(|parts| parts.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn prop_iterators_yield_strictly_increasing_non_overlapping_spans(text in turn_strategy()) {
        assert_iterators_strictly_ordered(&text);
    }

    #[test]
    fn prop_linear_aliaser_matches_baseline_oracle_verbatim(
        turns in prop::collection::vec(turn_strategy(), 1..=4),
        cap in prop::sample::select(vec![1usize, 3, 8, 64, 4096]),
    ) {
        let mut actual = SessionTokenAliaser::with_capacity(cap);
        let mut oracle = BaselineSessionTokenAliaser::with_capacity(cap);

        for turn in &turns {
            assert_iterators_strictly_ordered(turn);
            assert_turn_parity(&mut actual, &mut oracle, turn);
        }

        actual.clear_and_zeroize();
        oracle.clear_and_zeroize();
        assert_eq!(actual.len(), oracle.len());
        assert_eq!(actual.is_empty(), oracle.is_empty());

        for turn in &turns {
            assert_eq!(actual.decode(turn), oracle.decode(turn));
            assert_eq!(
                oracle_result_signature(&actual.decode_strict_for_sink(turn)),
                oracle_result_signature(&oracle.decode_strict_for_sink(turn)),
            );
        }
    }
}

#[test]
fn edge_cases_match_baseline_oracle_byte_for_byte() {
    let sha1 = wire_handle("sha_12345678");
    let sha2 = wire_handle("sha_22222222");
    let sha4 = wire_handle("sha_44444444");
    let sha_plain = wire_handle("sha_00000001");
    let sha_pass = wire_handle("sha_00000001|len=64|abcd..ef01");
    let pii2 = wire_handle("pii_00000002");
    let pii3 = wire_handle("pii_33333333");
    let org1_raw = wire_handle("org_11111111");
    let org1 = wire_sem("ООО", "org_11111111");
    let org3 = wire_sem("ООО", "org_00000003");
    let fio2 = wire_sem("ФизЛицо", "pii_22222222");

    let cases: Vec<String> = vec![
        "".to_owned(),
        "@".to_owned(),
        "@@".to_owned(),
        "@@@".to_owned(),
        "@@@@".to_owned(),
        "a".to_owned(),
        "Я".to_owned(),
        "🚀".to_owned(),
        "a@".to_owned(),
        "@a".to_owned(),
        "🚀@".to_owned(),
        "@🚀".to_owned(),
        "@O1".to_owned(),
        "@@O1".to_owned(),
        "@@@O1".to_owned(),
        "@@@@O1".to_owned(),
        "@О1".to_owned(),
        "@@О1".to_owned(),
        "@Я1".to_owned(),
        "@🚀1".to_owned(),
        "@X9".to_owned(),
        "@H99".to_owned(),
        "@P99".to_owned(),
        "@P99999999999999999999999".to_owned(),
        "@H99999999999999999999999".to_owned(),
        "user@P1.example".to_owned(),
        "привет@P1мир".to_owned(),
        "привет @P1 мир".to_owned(),
        "🚀@O1🚀".to_owned(),
        "🚀 @O1 🚀".to_owned(),
        format!("foo@{sha1}"),
        format!("@@{sha1}"),
        format!("{sha1}bar"),
        format!("x{sha1}y"),
        format!("prefix {org1} mid {sha2} suffix"),
        format!("{sha2}{org1}{pii3}"),
        format!("{org1}{fio2}"),
        format!("{org1}@O1"),
        format!("{sha2}@H1"),
        format!("{sha2}@@"),
        wire_sem("ООО", "sha_22222222"),
        format!("[ООО:{org1_raw}"),
        format!("[ООО:{org1_raw} ]"),
        format!("[{org1}]"),
        format!("{HANDLE_PREFIX}sha_{sha4}{HANDLE_SUFFIX}"),
        format!("{sha_pass} {sha_plain}"),
        "re-encode live @O1 and @H1 and @P1 with @@O1 and user@P1.example and @P99".to_owned(),
    ];

    let mut actual = SessionTokenAliaser::new();
    let mut oracle = BaselineSessionTokenAliaser::new();

    for input in &cases {
        assert_iterators_strictly_ordered(input);
        assert_turn_parity(&mut actual, &mut oracle, input);
    }

    // Exercise capacity exhaustion parity on a small table.
    let mut actual_small = SessionTokenAliaser::with_capacity(2);
    let mut oracle_small = BaselineSessionTokenAliaser::with_capacity(2);
    let overflow_input = format!("{sha_plain} {pii2} {org3} {}", wire_handle("sha_00000004"));
    assert_turn_parity(&mut actual_small, &mut oracle_small, &overflow_input);
    // Repeat existing aliases after overflow must still match.
    let repeat_input = format!("{sha_plain} @H1 @P1 @@H1 {pii2}");
    assert_turn_parity(&mut actual_small, &mut oracle_small, &repeat_input);

    // Post-burn parity.
    actual.clear_and_zeroize();
    oracle.clear_and_zeroize();
    for input in &cases {
        assert_eq!(actual.decode(input), oracle.decode(input));
        assert_eq!(
            oracle_result_signature(&actual.decode_strict_for_sink(input)),
            oracle_result_signature(&oracle.decode_strict_for_sink(input)),
        );
    }
}

#[test]
fn load_200kib_10000_handles_and_10000_tokens_roundtrip_and_linear_time() {
    const HANDLE_COUNT: usize = 10_000;
    const HALF: usize = HANDLE_COUNT / 2;

    let mut payload = String::with_capacity(280 * 1024);
    for i in 0..HALF {
        let sha = RefHandle::build(RefKind::Sha256, &format!("{i:08x}"), b"payload-sha")
            .expect("sha handle");
        let pii =
            RefHandle::build(RefKind::Pii, &format!("{i:08x}"), b"Ivanov").expect("pii handle");
        payload.push_str(sha.as_str());
        payload.push(' ');
        payload.push_str(pii.as_str());
        payload.push(' ');
    }
    assert!(
        payload.len() >= 200 * 1024,
        "payload must be >= 200 KiB, got {} bytes",
        payload.len()
    );
    assert_iterators_strictly_ordered(&payload);

    let mut aliaser = SessionTokenAliaser::with_capacity(HANDLE_COUNT + 64);

    let encode_start = Instant::now();
    let encoded = aliaser.encode(&payload).expect("encode 10k handles");
    let encode_elapsed = encode_start.elapsed();

    assert_eq!(aliaser.len(), HANDLE_COUNT);
    assert_eq!(encoded.split_whitespace().count(), HANDLE_COUNT);
    assert!(encoded.starts_with("@H1 @P1 "));
    assert!(encoded.ends_with(&format!("@H{HALF} @P{HALF} ")));

    let decode_start = Instant::now();
    let decoded = aliaser.decode(&encoded);
    let decode_elapsed = decode_start.elapsed();
    assert_eq!(decoded, payload, "decode roundtrip mismatch");

    let strict_start = Instant::now();
    let strict_decoded = aliaser
        .decode_strict_for_sink(&encoded)
        .expect("strict decode 10k tokens");
    let strict_elapsed = strict_start.elapsed();
    assert_eq!(strict_decoded, payload, "strict decode roundtrip mismatch");

    // Re-encoding already-live 10k micro-tokens must preserve them verbatim in linear time.
    let reencode_start = Instant::now();
    let reencoded = aliaser.encode(&encoded).expect("re-encode 10k live tokens");
    let reencode_elapsed = reencode_start.elapsed();
    assert_eq!(reencoded, encoded, "live micro-tokens must stay unescaped");

    // Linear-time guard: O(H^2) baseline takes seconds for 10k handles even in release,
    // whereas linear O(N) completes in a small fraction of a second even in debug builds.
    let budget = Duration::from_secs(5);
    assert!(
        encode_elapsed < budget,
        "encode 10k handles took {encode_elapsed:?} (budget {budget:?})"
    );
    assert!(
        decode_elapsed < budget,
        "decode 10k tokens took {decode_elapsed:?} (budget {budget:?})"
    );
    assert!(
        strict_elapsed < budget,
        "strict decode 10k tokens took {strict_elapsed:?} (budget {budget:?})"
    );
    assert!(
        reencode_elapsed < budget,
        "re-encode 10k live tokens took {reencode_elapsed:?} (budget {budget:?})"
    );

    // Mixed semantic tokens + bare handles load check (5,000 semantic tokens whose inner
    // handles must be filtered in O(S + H) + 5,000 standalone handles >= 250 KiB).
    let mut mixed = String::with_capacity(320 * 1024);
    for i in 0..HALF {
        let org =
            RefHandle::build(RefKind::Org, &format!("{i:08x}"), b"Vector").expect("org handle");
        let sha =
            RefHandle::build(RefKind::Sha256, &format!("{i:08x}"), b"digest").expect("sha handle");
        mixed.push_str("[ООО:");
        mixed.push_str(org.as_str());
        mixed.push_str("] ");
        mixed.push_str(sha.as_str());
        mixed.push(' ');
    }
    assert!(mixed.len() >= 200 * 1024);
    assert_iterators_strictly_ordered(&mixed);

    let mut mixed_aliaser = SessionTokenAliaser::with_capacity(HANDLE_COUNT + 64);
    let mixed_start = Instant::now();
    let mixed_wire = mixed_aliaser.encode(&mixed).expect("encode mixed 10k");
    let mixed_encode_elapsed = mixed_start.elapsed();
    assert_eq!(mixed_aliaser.len(), HANDLE_COUNT);
    assert_eq!(
        mixed_aliaser
            .decode_strict_for_sink(&mixed_wire)
            .expect("strict decode mixed 10k"),
        mixed
    );
    assert!(
        mixed_encode_elapsed < budget,
        "mixed 10k encode took {mixed_encode_elapsed:?} (budget {budget:?})"
    );

    // 200 KiB clean UTF-8 text without '@' exercises the bulk find('@') fast path.
    let clean_200k = "Кириллица и ASCII без спецсимвола 🚀 — ".repeat(4_096);
    assert!(clean_200k.len() >= 200 * 1024);
    let clean_start = Instant::now();
    assert_eq!(
        aliaser.encode(&clean_200k).expect("clean encode"),
        clean_200k
    );
    assert_eq!(aliaser.decode(&clean_200k), clean_200k);
    assert!(clean_start.elapsed() < budget);
}
