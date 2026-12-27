use broxy_ops::{FormatKind, ValidationReport, validate_syntax};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

fn assert_valid(doc: &str, label: &str) {
    match validate_syntax(FormatKind::Yaml, doc) {
        ValidationReport::Valid { .. } => {}
        ValidationReport::Invalid { error, .. } => panic!("{label}: unexpected error: {error}"),
    }
}

fn assert_invalid(doc: &str, expected_substr: &str, label: &str) {
    match validate_syntax(FormatKind::Yaml, doc) {
        ValidationReport::Valid { .. } => panic!("{label}: expected invalid YAML"),
        ValidationReport::Invalid { error, .. } => {
            assert!(
                error.contains(expected_substr),
                "{label}: expected error containing {expected_substr:?}, got {error:?}"
            );
        }
    }
}

#[test]
fn scalar_and_complex_key_parity() {
    let duplicates = [
        "{0x10: a, 16: b}",
        "{0o20: a, 16: b}",
        "{0x10: a, 0o20: b}",
        "{0x0: a, 0: b}",
        "{0o0: a, -0: b}",
        "{+0: a, 000: b}",
        "{+16: a, 0016: b}",
        "{-0016: a, -16: b}",
        "{0xDEADbeef: a, 0xdeadbeef: b}",
        "{1.0: a, 1.00: b}",
        "{1.20: a, .12e1: b}",
        "{0.0: a, -0.0: b}",
        "{0.0050: a, 5e-3: b}",
        "{100.00: a, 1e2: b}",
        "{10.050: a, 1005e-2: b}",
        "{.inf: a, +.INF: b}",
        "{-.inf: a, -.Inf: b}",
        "{.nan: a, .NaN: b}",
        "{1.: a, 1.0: b}",
        "{!!float 1: a, 1.0: b}",
        "{!!int '0x10': a, 16: b}",
        "{!!str 16: a, '16': b}",
        "{null: a, ~: b}",
        "{NULL: a, !!null '': b}",
        "{true: a, TRUE: b}",
        "{false: a, False: b}",
        "{1e1000000000000000000000000000000000: a, 10e999999999999999999999999999999999: b}",
        "{340282366920938463463374607431768211455: a, 0xffffffffffffffffffffffffffffffff: b}",
        "{340282366920938463463374607431768211455: a, 0o3777777777777777777777777777777777777777777: b}",
        "{340282366920938463463374607431768211456: a, 0x100000000000000000000000000000000: b}",
        "{340282366920938463463374607431768211456: a, 0o4000000000000000000000000000000000000000000: b}",
        "{1461501637330902918203684832716283019655932543018: a, 0x1000000000000000000000000000000000000002a: b}",
        "{0x1000000000000000000000000000000000000002a: a, 0o200000000000000000000000000000000000000000000000000052: b}",
        "? [a, b]\n: 1\n? [a, b]\n: 2\n",
        "? {k: 0x10, m: 1.0}\n: 1\n? {m: 1.00, k: 16}\n: 2\n",
        "root:\n  items:\n    - &cfg {port: 0x50, tls: True}\ncheck:\n  ? *cfg\n  : one\n  ? {tls: true, port: 80}\n  : two\n",
        "? {a: &inner [1, 2]}\n: 1\n? *inner\n: 2\n? [1, 2]\n: 3\n",
        "a:\n  b:\n    - c:\n        d: {x: 1, x: 2}\n",
        "{? !!map {a: 1}: x, ? {a: 1}: y}",
        "{? ! {a: 1}: x, ? {a: 1}: y}",
        "{? !!seq [1]: x, ? [1]: y}",
    ];
    for doc in duplicates {
        assert_invalid(doc, "duplicate", doc);
    }

    let valid_docs = [
        "{16: a, '16': b, 16.0: c}",
        "{0x10: a, '0x10': b}",
        "{0x+10: a, 16: b}",
        "{-0x10: a, -16: b}",
        "{0X10: a, 16: b}",
        "{+.nan: a, .nan: b}",
        "{.inf: a, -.inf: b}",
        "{340282366920938463463374607431768211455: a, 340282366920938463463374607431768211456: b}",
        "{-340282366920938463463374607431768211456: a, 340282366920938463463374607431768211456: b}",
        "{.: a, 1e: b, 1e+: c, 0x: d, 0o: e}",
        "? {k: 1}\n: a\n? {k: 2}\n: b\n",
        "{? !custom {a: 1}: x, ? {a: 1}: y}",
        "data: &a [1, 2]\nother: *a\n",
    ];
    for doc in valid_docs {
        assert_valid(doc, doc);
    }
}

#[test]
fn unanchored_non_key_explicit_tags_and_cross_doc_aliases_still_validated() {
    let invalid_values = [
        ("v: !!int \"not-an-int\"", "invalid"),
        ("v: !!int 0x", "invalid"),
        ("v: !!int 0x+10", "invalid"),
        ("v: !!int 0o8", "invalid"),
        ("v: !!float \"abc\"", "invalid"),
        ("v: !!float +.nan", "invalid"),
        ("v: !!bool \"yes\"", "invalid"),
        ("v: !!null \"none\"", "invalid"),
        ("v: !!map \"scalar\"", "invalid"),
        ("v: !!seq \"scalar\"", "invalid"),
        (
            "%TAG !y! tag:yaml.org,\n---\nv: !y!2002:int nope\n",
            "invalid",
        ),
        ("---\na: &x [1, 2]\n---\nb: *x\n", "unknown anchor"),
        ("v: *missing\n", "unknown anchor"),
    ];
    for (doc, expected) in invalid_values {
        assert_invalid(doc, expected, doc);
    }

    for doc in [
        "v: ! \"anything\"",
        "v: !!str 123",
        "v: !!int 0xdeadbeef",
        "v: !!int 0o755",
        "v: !!float -.INF",
        "v: !!bool TRUE",
        "v: !!null ~",
        "v: !custom whatever",
    ] {
        assert_valid(doc, doc);
    }
}

#[test]
fn yaml_billion_laughs_and_cyclic_anchors_stay_linear_and_catch_duplicates() {
    let mut dag = String::from("a0: &a0 [lol, lol, lol, lol, lol, lol, lol, lol, lol]\n");
    for level in 1..=20usize {
        let prev = level - 1;
        let _ = writeln!(
            dag,
            "a{level}: &a{level} [*a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}]"
        );
    }
    let started = Instant::now();
    assert_valid(&dag, "20-level billion laughs DAG");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "DAG validation took {:?}",
        started.elapsed()
    );

    let dag_dup = format!("{dag}dup: {{*a20 : 1, *a20 : 2}}\n");
    let started = Instant::now();
    assert_invalid(
        &dag_dup,
        "duplicate",
        "20-level billion laughs duplicate key",
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "DAG duplicate detection took {:?}",
        started.elapsed()
    );

    let structural_dag_dup = "\
a1: &a1 [lol, lol]
a2: &a2 [*a1, *a1]
a3: &a3 [*a2, *a2]
b1: &b1 [lol, lol]
b2: &b2 [*b1, *b1]
b3: &b3 [*b2, *b2]
check: {*a3 : 1, *b3 : 2}
";
    assert_invalid(structural_dag_dup, "duplicate", "structurally equal DAGs");

    let cycle_valid = "a: &a [*a, *a, *a, *a, *a, *a, *a, *a]\n";
    assert_valid(cycle_valid, "cyclic anchor parity with syntax_model");

    let cycle_dup_key = "{&a [*a, *a, *a, *a]: 1, *a : 2}";
    assert_invalid(cycle_dup_key, "duplicate", "cyclic anchor duplicate key");

    let cycle_alias_dup = "x: &a [*a, *a, *a, *a]\ny: {*a : 1, *a : 2}\n";
    assert_invalid(cycle_alias_dup, "duplicate", "cyclic alias duplicate key");
}

fn synthetic_k8s_openapi_yaml(deployments: usize, inject_duplicate: bool) -> String {
    let mut doc = String::with_capacity(deployments * 512);
    doc.push_str("apiVersion: v1\nkind: List\nitems:\n");
    for idx in 0..deployments {
        let _ = writeln!(
            doc,
            "  - apiVersion: apps/v1\n    kind: Deployment\n    metadata:\n      name: svc-{idx}\n      namespace: prod\n      labels:\n        app: svc-{idx}\n        tier: backend\n    spec:\n      replicas: 3\n      template:\n        spec:\n          containers:\n            - name: app\n              image: registry.internal/team/svc-{idx}:1.2.{idx}\n              ports:\n                - containerPort: 8080\n              env:\n                - name: ENDPOINT\n                  value: https://api.example.invalid/v1/svc/{idx}\n                - name: RATIO\n                  value: 0.75\n                - name: PATH_HINT\n                  value: /var/lib/services/svc-{idx}/data"
        );
        if inject_duplicate && idx + 1 == deployments {
            doc.push_str("      replicas: 4\n");
        }
    }
    doc
}

#[test]
fn large_k8s_yaml_and_100kb_hex_octal_scalars_stay_fast() {
    let valid_k8s = synthetic_k8s_openapi_yaml(300, false);
    assert!(valid_k8s.lines().count() > 6_000);
    let started = Instant::now();
    assert_valid(&valid_k8s, "6000+ line synthetic K8s YAML");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "large K8s YAML took {:?}",
        started.elapsed()
    );

    let dup_k8s = synthetic_k8s_openapi_yaml(300, true);
    assert_invalid(
        &dup_k8s,
        "duplicate",
        "6000+ line K8s YAML with late duplicate",
    );

    let hex_100k = format!("0x{}", "aB3f".repeat(25_000));
    let hex_100k_lower = format!("0x{}", "ab3f".repeat(25_000));
    let hex_100k_other = format!("0x{}ab3e", "ab3f".repeat(24_999));

    let started = Instant::now();
    assert_valid(&format!("blob: {hex_100k}\n"), "100KB 0x scalar value");
    assert_valid(
        &format!("blob: !!int {hex_100k}\n"),
        "100KB !!int 0x scalar value",
    );
    assert_invalid(
        &format!("blob: !!int {hex_100k}z\n"),
        "invalid",
        "100KB invalid !!int 0x scalar value",
    );
    assert_valid(
        &format!("? {hex_100k}\n: 1\n? {hex_100k_other}\n: 2\n"),
        "distinct 100KB 0x keys differing only in last nibble",
    );
    assert_invalid(
        &format!("? {hex_100k}\n: 1\n? {hex_100k_lower}\n: 2\n"),
        "duplicate",
        "duplicate 100KB 0x keys (case-insensitive)",
    );

    // 100_000 octal digits == 75_000 hex digits because 0o7777 == 0xfff.
    let oct_100k = format!("0o{}", "7777".repeat(25_000));
    let hex_equiv = format!("0x{}", "fff".repeat(25_000));
    assert_invalid(
        &format!("? {oct_100k}\n: 1\n? {hex_equiv}\n: 2\n"),
        "duplicate",
        "100KB octal key matching equivalent hex key",
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "100KB hex/octal suite took {:?}",
        started.elapsed()
    );
}

#[test]
fn big_decimal_fast_path_cross_base_equivalence_and_implicit_key_limit() {
    let dec_16k = "9".repeat(16_000);
    let dec_16k_other = format!("{}8", "9".repeat(15_999));
    let hex_16k = format!("0x{}", "aB3f".repeat(4_000));
    let oct_16k = format!("0o{}", "7531".repeat(4_000));

    let started = Instant::now();
    assert_valid(&format!("? {dec_16k}\n: one\n"), "16k explicit decimal key");
    assert_valid(
        &format!("? {dec_16k}\n: one\n? {dec_16k_other}\n: two\n"),
        "distinct 16k explicit decimal keys",
    );
    assert_invalid(
        &format!("? {dec_16k}\n: one\n? +000{dec_16k}\n: two\n"),
        "duplicate",
        "duplicate 16k explicit decimal keys",
    );
    assert_valid(
        &format!("? {dec_16k}\n: {hex_16k}\n"),
        "16k decimal key with 16k hex value",
    );
    assert_valid(&format!("? {hex_16k}\n: one\n"), "16k explicit hex key");
    assert_valid(&format!("? {oct_16k}\n: one\n"), "16k explicit octal key");
    assert_valid(
        &format!("? {hex_16k}\n: one\n? {oct_16k}\n: two\n"),
        "16k explicit hex + octal keys",
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "16k decimal/hex/octal suite took {:?}",
        started.elapsed()
    );

    // YAML 1.2 implicit (simple) keys exceeding 1024 characters must be rejected.
    assert!(
        !validate_syntax(FormatKind::Yaml, &format!("{}: one\n", "9".repeat(1025))).is_valid(),
        "implicit key > 1024 bytes must fail"
    );
    assert!(
        !validate_syntax(FormatKind::Yaml, &format!("0x{}: one\n", "f".repeat(1024))).is_valid(),
        "implicit hex key > 1024 bytes must fail"
    );

    // Cross-base equivalence for > u128::MAX in both orders across flat, complex,
    // anchored, tagged, and multi-document YAML.
    const D40: &str = "10000000000000000000000000000000000000000";
    const H40: &str = "0x1d6329f1c35ca4bfabb9f5610000000000";
    const O40: &str = "0o165431237070327122277527347653020000000000000";
    const H40_PLUS_1: &str = "0x1d6329f1c35ca4bfabb9f5610000000001";

    let cross_dups = [
        format!("{{{D40}: a, {H40}: b}}"),
        format!("{{{H40}: a, {D40}: b}}"),
        format!("{{{D40}: a, {O40}: b}}"),
        format!("{{{O40}: a, {D40}: b}}"),
        format!("{{+000{D40}: a, 0x000{}: b}}", H40.trim_start_matches("0x")),
        format!("{{? [{D40}]: a, ? [{H40}]: b}}"),
        format!("{{? [{H40}]: a, ? [{D40}]: b}}"),
        format!("? {{x: {D40}, y: 1}}\n: a\n? {{y: 1, x: {H40}}}\n: b\n"),
        format!("? {{x: {H40}, y: 1}}\n: a\n? {{y: 1, x: {D40}}}\n: b\n"),
        format!("{{&k {D40}: a, {H40}: b}}"),
        format!("{{&k {H40}: a, {D40}: b}}"),
        format!("{{k: &a {D40}, ? *a : 1, ? {H40} : 2}}"),
        format!("{{k: &a {H40}, ? *a : 1, ? {D40} : 2}}"),
        format!("k: &a {D40}\n? *a\n: 1\n? {H40}\n: 2\n"),
        format!("k: &a {H40}\n? *a\n: 1\n? {D40}\n: 2\n"),
        format!("{{!!int '{D40}': a, !!int '{H40}': b}}"),
        format!("{{!!int '{H40}': a, !!int '{D40}': b}}"),
        format!("---\n? {dec_16k}\n: 1\n---\n{{{D40}: a, {H40}: b}}\n"),
    ];
    for doc in &cross_dups {
        assert_invalid(doc, "duplicate", doc);
    }

    let cross_valid = [
        format!("{{{D40}: a, {H40_PLUS_1}: b}}"),
        format!("{{{H40_PLUS_1}: a, {D40}: b}}"),
        format!("{{? [{D40}]: a, ? [{H40_PLUS_1}]: b}}"),
        format!("{{-{D40}: a, {H40}: b}}"),
        format!("{{'{D40}': a, {H40}: b}}"),
        format!("k: &a {D40}\n? *a\n: 1\n? {H40_PLUS_1}\n: 2\n"),
        format!("---\n? {H40}\n: 1\n---\n? {dec_16k}\n: 2\n"),
    ];
    for doc in &cross_valid {
        assert_valid(doc, doc);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, rng_seed: RngSeed::Fixed(0x59414d36), ..ProptestConfig::default() })]
    #[test]
    fn prop_u128_hex_octal_decimal_keys_always_collide(n in any::<u128>()) {
        let hex_doc = format!("{{{n}: 1, 0x{n:x}: 2}}");
        prop_assert!(!validate_syntax(FormatKind::Yaml, &hex_doc).is_valid());
        let oct_doc = format!("{{{n}: 1, 0o{n:o}: 2}}");
        prop_assert!(!validate_syntax(FormatKind::Yaml, &oct_doc).is_valid());
        let distinct = format!("{{{n}: 1, '{n}': 2}}");
        prop_assert!(validate_syntax(FormatKind::Yaml, &distinct).is_valid());
    }
}
