//! Differential parity, iterator-ordering, edge-case, and linear-time load tests for
//! `SessionTokenAliaser` against `40d33fcb1d21` with the static capacity error.

#[path = "session_alias_linear_parity/cases.rs"]
mod cases;
#[path = "session_alias_linear_parity/oracle.rs"]
mod oracle;

use std::time::{Duration, Instant};

use broxy_proxy::{MAX_SESSION_ALIASES, ProxyError, SessionTokenAliaser};
use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, RefHandle, RefKind};
use proptest::prelude::*;

use cases::{assert_iterators_strictly_ordered, gate_cases, turn_strategy, wire_handle, wire_sem};
use oracle::{BaselineSessionTokenAliaser, assert_turn_parity, oracle_result_signature};

#[test]
fn overflow_has_one_static_error_and_preserves_the_ledger() -> Result<(), ProxyError> {
    for limit in [1, 2, 11] {
        let mut session = SessionTokenAliaser::with_capacity(limit);
        let org = |n: usize| wire_sem("ООО", &format!("org_{n:08x}"));
        for n in 0..limit {
            session.encode(&org(n))?;
        }
        assert!(matches!(
            session.encode(&org(limit)),
            Err(ProxyError::InvalidHttp(message)) if message == "session alias ledger capacity exceeded"
        ));
        assert_eq!(session.len(), limit);
        assert_eq!(session.encode(&org(0))?, "@O1");
        assert_eq!(session.decode_strict_for_sink("@O1")?, org(0));
    }
    Ok(())
}

#[test]
fn default_limit_allows_reuse_and_restarts_numbering_after_clear() -> Result<(), ProxyError> {
    let mut session = SessionTokenAliaser::new();
    let org = |n: usize| wire_sem("ООО", &format!("org_{n:08x}"));
    for n in 0..MAX_SESSION_ALIASES {
        assert_eq!(session.encode(&org(n))?, format!("@O{}", n + 1));
    }
    let extra = org(MAX_SESSION_ALIASES);
    assert!(session.encode(&extra).is_err());
    assert_eq!(session.len(), MAX_SESSION_ALIASES);
    assert_eq!(session.encode(&org(0))?, "@O1");
    assert_eq!(session.decode_strict_for_sink("@O1")?, org(0));

    session.clear_and_zeroize();
    assert!(session.decode_strict_for_sink("@O1").is_err());
    assert_eq!(session.encode(&extra)?, "@O1");
    assert_eq!(session.decode_strict_for_sink("@O1")?, extra);
    Ok(())
}

#[test]
fn dense_escapes_preserve_utf8_and_live_alias_boundaries() {
    let mut actual = SessionTokenAliaser::new();
    let mut oracle = BaselineSessionTokenAliaser::new();
    assert_turn_parity(&mut actual, &mut oracle, &wire_sem("ООО", "org_00000001"));
    for unit in ["@@", "x@", "©@", "@@|", "@O1 ", "@@O1 ", "😀@@"] {
        let run = unit.repeat(4096);
        assert_turn_parity(&mut actual, &mut oracle, &format!("{run} @O1 @@ @"));
    }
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
