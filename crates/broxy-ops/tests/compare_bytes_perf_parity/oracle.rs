use broxy_ops::{EqVerdict, compare_bytes};

/// Exact `40d33fcb1d21` baseline implementation of `compare_bytes` used as the differential oracle.
pub(super) fn ref_compare_bytes(a: &[u8], b: &[u8]) -> EqVerdict {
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

pub(super) fn pattern(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u8 = 13;
    for _ in 0..len {
        out.push(state);
        state = state.wrapping_add(37);
    }
    out
}

pub(super) fn assert_parity(a: &[u8], b: &[u8]) -> EqVerdict {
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

pub(super) fn flip_at(buf: &mut [u8], pos: usize, mask: u8) {
    if let Some(slot) = buf.get_mut(pos) {
        *slot ^= mask;
    }
}
