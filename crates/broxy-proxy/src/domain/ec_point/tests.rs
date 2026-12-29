use super::curves::{P256, P384, P521};
use super::decompress_p256_point;
use super::field::{PrimeField, add_mod, bit_at, small_limb, sub_mod};

fn ref_mul_mod<const N: usize>(a: &[u64; N], b: &[u64; N], p: &[u64; N], bits: usize) -> [u64; N] {
    let mut acc = [0u64; N];
    let mut cur = *a;
    for bit in 0..bits {
        if bit_at(b, bit) {
            acc = add_mod(&acc, &cur, p);
        }
        cur = add_mod(&cur, &cur, p);
    }
    acc
}

fn ref_pow_mod<const N: usize>(
    base: &[u64; N],
    exp: &[u64; N],
    p: &[u64; N],
    bits: usize,
) -> [u64; N] {
    let mut res = small_limb(1);
    let mut cur = *base;
    for bit in 0..bits {
        if bit_at(exp, bit) {
            res = ref_mul_mod(&res, &cur, p, bits);
        }
        cur = ref_mul_mod(&cur, &cur, p, bits);
    }
    res
}

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn rand_elem<const N: usize>(state: &mut u64, p: &[u64; N], top_mask: u64) -> [u64; N] {
    let mut out = [0u64; N];
    for slot in &mut out {
        *slot = next_u64(state);
    }
    if let Some(last) = out.last_mut() {
        *last &= top_mask;
    }
    add_mod(&out, &[0u64; N], p)
}

fn assert_field_parity<const N: usize, F: PrimeField<N>>(
    field: &F,
    sqrt_exp: &[u64; N],
    bits: u16,
    top_mask: u64,
    extra: &[[u64; N]],
) {
    let (p, nbits) = (field.modulus(), usize::from(bits));
    let (zero, one, two, three, five) = (
        [0u64; N],
        small_limb(1),
        small_limb(2),
        small_limb(3),
        small_limb(5),
    );
    let (p_m1, p_m2) = (sub_mod(p, &one, p), sub_mod(p, &two, p));
    let mut u128_max = [0u64; N];
    if let Some(s) = u128_max.first_mut() {
        *s = u64::MAX;
    }
    if let Some(s) = u128_max.get_mut(1) {
        *s = u64::MAX;
    }
    let mut elems = vec![
        zero,
        one,
        two,
        five,
        p_m1,
        p_m2,
        small_limb(u64::MAX),
        u128_max,
    ];
    elems.extend_from_slice(extra);
    let mut seed = 0x2026_1227_u64 ^ u64::from(bits);
    for _ in 0..8 {
        elems.push(rand_elem(&mut seed, p, top_mask));
    }
    for a in &elems {
        for b in &elems {
            assert_eq!(field.mul_mod(a, b), ref_mul_mod(a, b, p, nbits));
        }
    }
    let rand_base = rand_elem(&mut seed, p, top_mask);
    let rand_exp = rand_elem(&mut seed, p, top_mask);
    for base in [zero, five, p_m2, rand_base] {
        for exp in [zero, one, two, three, *sqrt_exp, rand_exp] {
            assert_eq!(
                field.pow_mod(&base, &exp),
                ref_pow_mod(&base, &exp, p, nbits)
            );
        }
    }
    for base in &elems {
        if *base != zero {
            assert_eq!(field.pow_mod(base, &p_m1), one);
        }
    }
}

#[test]
fn fast_field_arithmetic_matches_bitwise_reference_across_all_curves() {
    assert_field_parity(&P256.field, &P256.sqrt_exp, 256, u64::MAX, &[]);
    assert_field_parity(&P384.field, &P384.sqrt_exp, 384, u64::MAX, &[]);
    let p521_adv = [
        0x3333_3333_3333_3333,
        0x3333_3333_3333_3333,
        0x3333_3333_3333_3333,
        0x3333_3333_3333_3333,
        0x3333_3333_3333_3333,
        0x3333_3333_3333_3333,
        0x3333_3333_3333_3333,
        0x3333_3333_3333_3333,
        0x0133,
    ];
    assert_field_parity(&P521.field, &P521.sqrt_exp, 521, 0x01ff, &[p521_adv]);
    assert_eq!(P521.field.mul_mod(&small_limb(5), &p521_adv), small_limb(2));
}

#[test]
fn decompress_p256_round_trips_both_parities_and_x_zero() -> Result<(), Box<dyn std::error::Error>>
{
    let mut x0_even = [0u8; 33];
    if let Some(first) = x0_even.first_mut() {
        *first = 0x02;
    }
    let mut x0_odd = x0_even;
    if let Some(first) = x0_odd.first_mut() {
        *first = 0x03;
    }
    let dec_even = decompress_p256_point(&x0_even)?;
    let dec_odd = decompress_p256_point(&x0_odd)?;
    let expected_y_even = [
        0x66, 0x48, 0x5c, 0x78, 0x0e, 0x2f, 0x83, 0xd7, 0x24, 0x33, 0xbd, 0x5d, 0x84, 0xa0, 0x6b,
        0xb6, 0x54, 0x1c, 0x2a, 0xf3, 0x1d, 0xae, 0x87, 0x17, 0x28, 0xbf, 0x85, 0x6a, 0x17, 0x4f,
        0x93, 0xf4,
    ];
    assert_eq!(dec_even.first().copied(), Some(0x04));
    assert_eq!(dec_even.get(33..65), Some(expected_y_even.as_slice()));
    assert_eq!(dec_odd.last().copied().unwrap_or(0) & 1, 1);
    assert_eq!(decompress_p256_point(&dec_even)?, dec_even);
    assert_eq!(decompress_p256_point(&dec_odd)?, dec_odd);
    assert_eq!(dec_even.get(1..33), dec_odd.get(1..33));
    assert_ne!(dec_even.get(33..65), dec_odd.get(33..65));
    assert!(decompress_p256_point(&[0x00]).is_err());
    Ok(())
}
