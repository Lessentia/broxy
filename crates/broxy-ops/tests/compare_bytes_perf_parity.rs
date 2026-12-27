//! Differential parity tests for chunked `compare_bytes` against the `40d33fcb1d21` baseline.

use broxy_ops::{DiffKind, EqVerdict, compare_bytes};
use proptest::prelude::*;

/// Exact `40d33fcb1d21` baseline implementation of `compare_bytes` used as the differential oracle.
fn ref_compare_bytes(a: &[u8], b: &[u8]) -> EqVerdict {
    let min_len = a.len().min(b.len());
    for (idx, (&ba, &bb)) in a.iter().zip(b).enumerate() {
        if ba != bb {
            let xor = ba ^ bb;
            let bit_in_byte = xor.leading_zeros();
            return EqVerdict::Different {
                len_a: a.len(),
                len_b: b.len(),
                first_diff_byte: idx,
                first_diff_bit: bit_in_byte,
                byte_a: Some(ba),
                byte_b: Some(bb),
            };
        }
    }
    if a.len() == b.len() {
        EqVerdict::Equal { len: a.len() }
    } else {
        EqVerdict::Different {
            len_a: a.len(),
            len_b: b.len(),
            first_diff_byte: min_len,
            first_diff_bit: 0,
            byte_a: a.get(min_len).copied(),
            byte_b: b.get(min_len).copied(),
        }
    }
}

fn pattern(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u8 = 13;
    for _ in 0..len {
        out.push(state);
        state = state.wrapping_add(37);
    }
    out
}

fn assert_parity(a: &[u8], b: &[u8]) -> EqVerdict {
    let actual = compare_bytes(a, b);
    let expected = ref_compare_bytes(a, b);
    assert_eq!(actual, expected, "verdict mismatch");
    assert_eq!(actual.is_equal(), expected.is_equal(), "is_equal mismatch");
    assert_eq!(
        actual.diff_kind(),
        expected.diff_kind(),
        "diff_kind mismatch"
    );
    actual
}

fn flip_at(buf: &mut [u8], pos: usize, mask: u8) {
    if let Some(slot) = buf.get_mut(pos) {
        *slot ^= mask;
    }
}

#[test]
fn first_byte_diff_parity() {
    let lengths = [1usize, 2, 64, 1024, 65_536];
    for len_left in lengths {
        let left = pattern(len_left);
        for len_right in lengths {
            let mut right = pattern(len_right);
            for bit in 0u8..8 {
                let mask = 0x80u8 >> bit;
                flip_at(&mut right, 0, mask);

                let verdict = assert_parity(&left, &right);
                assert_eq!(
                    verdict,
                    EqVerdict::Different {
                        len_a: len_left,
                        len_b: len_right,
                        first_diff_byte: 0,
                        first_diff_bit: u32::from(bit),
                        byte_a: left.first().copied(),
                        byte_b: right.first().copied(),
                    }
                );
                assert_eq!(
                    verdict.diff_kind(),
                    Some(DiffKind::Byte {
                        byte_index: 0,
                        bit_in_byte: bit,
                        global_bit: usize::from(bit),
                    })
                );

                flip_at(&mut right, 0, mask);
            }
        }
    }
}

#[test]
fn equal_buffers_across_chunk_boundaries() {
    let lengths = [
        0usize, 1, 2, 31, 32, 33, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255, 256, 257, 1024,
        4096,
    ];
    for len in lengths {
        let buf = pattern(len);
        let verdict = assert_parity(&buf, &buf);
        assert_eq!(verdict, EqVerdict::Equal { len });
        assert!(verdict.is_equal());
        assert_eq!(verdict.diff_kind(), None);
    }
}

#[test]
fn diff_at_chunk_boundary_and_last_byte_positions() {
    let lengths = [1usize, 63, 64, 65, 127, 128, 129, 256, 1024];
    for len in lengths {
        let base = pattern(len);
        let candidates = [0usize, 1, 31, 32, 62, 63, 64, 65, 126, 127, 128, len - 1];
        for pos in candidates {
            if pos >= len {
                continue;
            }
            let mut mutated = base.clone();
            flip_at(&mut mutated, pos, 0x01);
            let verdict = assert_parity(&base, &mutated);
            assert_eq!(
                verdict,
                EqVerdict::Different {
                    len_a: len,
                    len_b: len,
                    first_diff_byte: pos,
                    first_diff_bit: 7,
                    byte_a: base.get(pos).copied(),
                    byte_b: mutated.get(pos).copied(),
                }
            );
            assert_parity(&mutated, &base);

            // Adding later mutations must still report the earliest differing byte.
            if pos + 1 < len {
                flip_at(&mut mutated, pos + 1, 0x80);
            }
            if len - 1 > pos {
                flip_at(&mut mutated, len - 1, 0xFF);
            }
            let multi_verdict = assert_parity(&base, &mutated);
            assert_eq!(multi_verdict, verdict);
        }
    }
}

#[test]
fn all_eight_bit_positions_and_msb_precedence() {
    let offsets = [0usize, 1, 63, 64, 65, 127, 128, 129];
    let base = pattern(200);
    for pos in offsets {
        for bit in 0u8..8 {
            let msb_mask = 0x80u8 >> bit;
            let mut single_flip = base.clone();
            flip_at(&mut single_flip, pos, msb_mask);

            let verdict = assert_parity(&base, &single_flip);
            assert_eq!(
                verdict,
                EqVerdict::Different {
                    len_a: base.len(),
                    len_b: base.len(),
                    first_diff_byte: pos,
                    first_diff_bit: u32::from(bit),
                    byte_a: base.get(pos).copied(),
                    byte_b: single_flip.get(pos).copied(),
                }
            );
            assert_eq!(
                verdict.diff_kind(),
                Some(DiffKind::Byte {
                    byte_index: pos,
                    bit_in_byte: bit,
                    global_bit: pos * 8 + usize::from(bit),
                })
            );

            // Flipping lower-significance bits alongside `msb_mask` keeps `first_diff_bit == bit`.
            let lower_mask = msb_mask.wrapping_sub(1);
            let mut multi_flip = base.clone();
            flip_at(&mut multi_flip, pos, msb_mask | lower_mask);
            let multi_verdict = assert_parity(&base, &multi_flip);
            assert_eq!(multi_verdict.diff_kind(), verdict.diff_kind());
        }
    }
}

#[test]
fn exhaustive_all_byte_pairs_at_chunk_start_end_and_tail() {
    let mut left = [0u8; 65];
    let mut right = [0u8; 65];
    for pos in [0usize, 63, 64] {
        for left_val in 0u8..=u8::MAX {
            for right_val in 0u8..=u8::MAX {
                if let Some(slot) = left.get_mut(pos) {
                    *slot = left_val;
                }
                if let Some(slot) = right.get_mut(pos) {
                    *slot = right_val;
                }
                assert_eq!(
                    compare_bytes(&left, &right),
                    ref_compare_bytes(&left, &right)
                );
            }
        }
        if let Some(slot) = left.get_mut(pos) {
            *slot = 0;
        }
        if let Some(slot) = right.get_mut(pos) {
            *slot = 0;
        }
    }
}

#[test]
fn length_only_differences_across_chunk_boundaries() {
    let prefix_lengths = [0usize, 1, 63, 64, 65, 127, 128, 129, 1024];
    let extra_lengths = [1usize, 2, 63, 64, 65, 130];
    for prefix_len in prefix_lengths {
        let short = pattern(prefix_len);
        for extra in extra_lengths {
            let long = pattern(prefix_len + extra);

            let short_vs_long = assert_parity(&short, &long);
            assert_eq!(
                short_vs_long,
                EqVerdict::Different {
                    len_a: prefix_len,
                    len_b: prefix_len + extra,
                    first_diff_byte: prefix_len,
                    first_diff_bit: 0,
                    byte_a: None,
                    byte_b: long.get(prefix_len).copied(),
                }
            );
            assert_eq!(
                short_vs_long.diff_kind(),
                Some(DiffKind::LengthOnly {
                    common_prefix_bytes: prefix_len,
                })
            );

            let long_vs_short = assert_parity(&long, &short);
            assert_eq!(
                long_vs_short,
                EqVerdict::Different {
                    len_a: prefix_len + extra,
                    len_b: prefix_len,
                    first_diff_byte: prefix_len,
                    first_diff_bit: 0,
                    byte_a: long.get(prefix_len).copied(),
                    byte_b: None,
                }
            );
        }
    }
}

#[test]
fn different_lengths_with_difference_inside_common_prefix_and_tail() {
    let cases = [
        (63usize, 195usize, 0usize),
        (63, 195, 62),
        (64, 195, 63),
        (70, 130, 63),
        (70, 130, 64),
        (70, 130, 69),
        (129, 260, 64),
        (129, 260, 127),
        (129, 260, 128),
    ];
    for (len_short, len_long, diff_pos) in cases {
        let short = pattern(len_short);
        let mut long = pattern(len_long);
        flip_at(&mut long, diff_pos, 0x20);
        // Also perturb bytes past `len_short` so trailing bytes cannot leak into prefix scan.
        flip_at(&mut long, len_short, 0xFF);
        assert_parity(&short, &long);
        assert_parity(&long, &short);
    }
}

#[test]
fn multi_kilobyte_buffer_parity() {
    let len = 65_537usize;
    let base = pattern(len);
    assert_eq!(assert_parity(&base, &base), EqVerdict::Equal { len });

    for pos in [0usize, 63, 64, 32_767, 32_768, 65_535, 65_536] {
        let mut mutated = base.clone();
        flip_at(&mut mutated, pos, 0x40);
        assert_parity(&base, &mutated);
        assert_parity(&mutated, &base);
    }

    let shorter = pattern(len - 1);
    assert_parity(&shorter, &base);
    assert_parity(&base, &shorter);
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]

    #[test]
    fn prop_compare_bytes_matches_reference_arbitrary(
        a in proptest::collection::vec(any::<u8>(), 0..512),
        b in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let actual = compare_bytes(&a, &b);
        let expected = ref_compare_bytes(&a, &b);
        prop_assert_eq!(&actual, &expected);
        prop_assert_eq!(actual.diff_kind(), expected.diff_kind());
    }

    #[test]
    fn prop_compare_bytes_matches_reference_shared_prefix(
        prefix in proptest::collection::vec(any::<u8>(), 0..512),
        left_tail in proptest::collection::vec(any::<u8>(), 0..160),
        right_tail in proptest::collection::vec(any::<u8>(), 0..160),
    ) {
        let mut a = prefix.clone();
        a.extend_from_slice(&left_tail);
        let mut b = prefix;
        b.extend_from_slice(&right_tail);

        let actual = compare_bytes(&a, &b);
        let expected = ref_compare_bytes(&a, &b);
        prop_assert_eq!(&actual, &expected);
        prop_assert_eq!(actual.diff_kind(), expected.diff_kind());
        prop_assert_eq!(compare_bytes(&a, &a), ref_compare_bytes(&a, &a));
    }

    #[test]
    fn prop_compare_bytes_matches_reference_single_mutation(
        base in proptest::collection::vec(any::<u8>(), 1..512),
        offset_raw in 0usize..512,
        xor_mask in 1u8..=u8::MAX,
        left_extra in proptest::collection::vec(any::<u8>(), 0..130),
        right_extra in proptest::collection::vec(any::<u8>(), 0..130),
    ) {
        let offset = offset_raw % base.len();
        let mut a = base.clone();
        a.extend_from_slice(&left_extra);
        let mut b = base;
        flip_at(&mut b, offset, xor_mask);
        b.extend_from_slice(&right_extra);

        let actual = compare_bytes(&a, &b);
        let expected = ref_compare_bytes(&a, &b);
        prop_assert_eq!(&actual, &expected);
        prop_assert_eq!(actual.diff_kind(), expected.diff_kind());
    }
}
