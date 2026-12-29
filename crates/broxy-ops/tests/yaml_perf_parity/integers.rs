use super::{assert_invalid, assert_valid};
use broxy_ops::{FormatKind, validate_syntax};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use std::time::{Duration, Instant};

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

#[test]
fn first_large_radix_preserves_existing_numeric_and_collection_ids() {
    // 2^128 and its successor sit immediately above the small integer path.
    let decimal = format!("{}{}", u128::MAX / 10, u128::MAX % 10 + 1);
    let next = format!("{}{}", u128::MAX / 10, u128::MAX % 10 + 2);
    let hex = "0x100000000000000000000000000000000";
    let octal = format!("0o4{}", "0".repeat(42));
    for key in [hex, &octal] {
        let prior = format!("? [key, &n {decimal}]\n: one\n? {next}\n: two\n");
        assert_valid(
            &format!("{prior}? {key}\n: three\n? [key, {next}]\n: four\n"),
            "distinct keys after a change of radix",
        );
        for duplicate in [format!("[key, {key}]"), "[key, *n]".to_owned()] {
            assert_invalid(
                &format!("{prior}? {key}\n: three\n? {duplicate}\n: four\n"),
                "duplicate",
                "large IDs inside collection keys",
            );
        }
        assert_invalid(
            &format!("{{{key}: a, !!int '+000{decimal}': b}}"),
            "duplicate",
            "explicit decimal after radix",
        );
        assert_valid(
            &format!("{{{key}: a, '{decimal}': b, -{decimal}: c}}"),
            "integer, string, and negative integer stay distinct",
        );
    }
}
