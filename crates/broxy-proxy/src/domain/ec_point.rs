//! SEC 1 §2.3.4 exact elliptic-curve public-key point validation for NIST P-256, P-384, and P-521.

mod field;

use super::der::{
    crypto_error, expect_tag, read_der_tlv, validate_algorithm_id, validate_bit_string,
    validate_der_tree, validate_oid, validate_set_ordering,
};
use crate::ProxyError;
use field::{
    MontParams, P256_FIELD, P384_FIELD, P521Field, PrimeField, add_mod, from_be_bytes_lt, is_odd,
    small_limb, sub_mod, to_be_bytes,
};
use zeroize::Zeroizing;

const EC_PUBLIC_KEY_OID: &[u8] = &[42, 134, 72, 206, 61, 2, 1];
const P256_OID: &[u8] = &[42, 134, 72, 206, 61, 3, 1, 7];
const P384_OID: &[u8] = &[43, 129, 4, 0, 34];
const P521_OID: &[u8] = &[43, 129, 4, 0, 35];

struct Curve<const N: usize, F> {
    coord_len: usize,
    field: F,
    b: [u64; N],
    sqrt_exp: [u64; N],
}

const P256: Curve<4, MontParams<4>> = Curve {
    coord_len: 32,
    field: P256_FIELD,
    b: [0x3bce_3c3e_27d2_604b, 0x651d_06b0_cc53_b0f6, 0xb3eb_bd55_7698_86bc, 0x5ac6_35d8_aa3a_93e7],
    sqrt_exp: [0, 0x4000_0000, 0x4000_0000_0000_0000, 0x3fff_ffff_c000_0000],
};

const P384: Curve<6, MontParams<6>> = Curve {
    coord_len: 48,
    field: P384_FIELD,
    b: [
        0x2a85_c8ed_d3ec_2aef, 0xc656_398d_8a2e_d19d, 0x0314_088f_5013_875a,
        0x181d_9c6e_fe81_4112, 0x988e_056b_e3f8_2d19, 0xb331_2fa7_e23e_e7e4,
    ],
    sqrt_exp: [0x4000_0000, 0xbfff_ffff_c000_0000, u64::MAX, u64::MAX, u64::MAX, 0x3fff_ffff_ffff_ffff],
};

const P521: Curve<9, P521Field> = Curve {
    coord_len: 66,
    field: P521Field,
    b: [
        0xef45_1fd4_6b50_3f00, 0x3573_df88_3d2c_34f1, 0x1652_c0bd_3bb1_bf07,
        0x5619_3951_ec7e_937b, 0xb8b4_8991_8ef1_09e1, 0xa2da_725b_99b3_15f3,
        0x929a_21a0_b685_40ee, 0x953e_b961_8e1c_9a1f, 0x51,
    ],
    sqrt_exp: [0, 0, 0, 0, 0, 0, 0, 0, 0x80],
};

fn curve_rhs<const N: usize, F: PrimeField<N>>(curve: &Curve<N, F>, x: &[u64; N]) -> [u64; N] {
    let p = curve.field.modulus();
    let x2 = curve.field.mul_mod(x, x);
    let sq_minus_3 = sub_mod(&x2, &small_limb(3), p);
    let cubic = curve.field.mul_mod(&sq_minus_3, x);
    add_mod(&cubic, &curve.b, p)
}

fn validate_uncompressed_point<const N: usize, F: PrimeField<N>>(
    curve: &Curve<N, F>,
    coords: &[u8],
) -> Result<(), ProxyError> {
    if coords.len() != curve.coord_len * 2 { return Err(crypto_error()); }
    let p = curve.field.modulus();
    let (xb, yb) = coords.split_at_checked(curve.coord_len).ok_or_else(crypto_error)?;
    let x = from_be_bytes_lt(xb, p).ok_or_else(crypto_error)?;
    let y = from_be_bytes_lt(yb, p).ok_or_else(crypto_error)?;
    if curve.field.mul_mod(&y, &y) != curve_rhs(curve, &x) { return Err(crypto_error()); }
    Ok(())
}

fn resolve_compressed_y<const N: usize, F: PrimeField<N>>(
    curve: &Curve<N, F>,
    prefix: u8,
    coords: &[u8],
) -> Result<[u64; N], ProxyError> {
    if coords.len() != curve.coord_len { return Err(crypto_error()); }
    let p = curve.field.modulus();
    let x = from_be_bytes_lt(coords, p).ok_or_else(crypto_error)?;
    let rhs = curve_rhs(curve, &x);
    let mut y = curve.field.pow_mod(&rhs, &curve.sqrt_exp);
    if curve.field.mul_mod(&y, &y) != rhs || (y == [0u64; N] && prefix == 0x03) {
        return Err(crypto_error());
    }
    if y != [0u64; N] && is_odd(&y) != (prefix == 0x03) { y = sub_mod(p, &y, p); }
    Ok(y)
}

fn validate_curve_point<const N: usize, F: PrimeField<N>>(
    curve: &Curve<N, F>,
    key_bytes: &[u8],
) -> Result<(), ProxyError> {
    let (&prefix, coords) = key_bytes.split_first().ok_or_else(crypto_error)?;
    match prefix {
        0x04 => validate_uncompressed_point(curve, coords),
        0x02 | 0x03 => resolve_compressed_y(curve, prefix, coords).map(|_| ()),
        _ => Err(crypto_error()),
    }
}

/// Validate and normalize a NIST P-256 point (`0x04`, `0x02`, or `0x03`) into its canonical 65-byte uncompressed form.
pub(crate) fn decompress_p256_point(key_bytes: &[u8]) -> Result<[u8; 65], ProxyError> {
    let (&prefix, coords) = key_bytes.split_first().ok_or_else(crypto_error)?;
    match prefix {
        0x04 => {
            validate_uncompressed_point(&P256, coords)?;
            <[u8; 65]>::try_from(key_bytes).map_err(|_| crypto_error())
        }
        0x02 | 0x03 => {
            let y = resolve_compressed_y(&P256, prefix, coords)?;
            let mut out = [0u8; 65];
            if let Some(first) = out.first_mut() { *first = 0x04; }
            if let Some(x_dst) = out.get_mut(1..33) { x_dst.copy_from_slice(coords); }
            if let Some(y_dst) = out.get_mut(33..65) { to_be_bytes(&y, y_dst); }
            Ok(out)
        }
        _ => Err(crypto_error()),
    }
}

/// Validate an EC public key point against its named curve per SEC 1 §2.3.4 & RFC 5480 §2.1.1.
pub(crate) fn validate_ec_public_key(curve_oid: &[u8], key_bytes: &[u8]) -> Result<(), ProxyError> {
    if curve_oid == P256_OID {
        validate_curve_point(&P256, key_bytes)
    } else if curve_oid == P384_OID {
        validate_curve_point(&P384, key_bytes)
    } else if curve_oid == P521_OID {
        validate_curve_point(&P521, key_bytes)
    } else {
        let (&prefix, coords) = key_bytes.split_first().ok_or_else(crypto_error)?;
        match prefix {
            0x04 if coords.len() >= 32 && coords.len().is_multiple_of(2) => Ok(()),
            0x02 | 0x03 if coords.len() >= 16 => Ok(()),
            _ => Err(crypto_error()),
        }
    }
}

pub(crate) struct P256Pkcs8Key {
    pub(crate) scalar: Zeroizing<[u8; 32]>,
    pub(crate) embedded_public: Option<[u8; 65]>,
}

fn parse_ec_private_key(priv_octets: &[u8]) -> Result<P256Pkcs8Key, ProxyError> {
    let (ec_seq, ec_tail) = expect_tag(priv_octets, 0x30).ok_or_else(crypto_error)?;
    let (ec_ver, ec_rest) = expect_tag(ec_seq, 0x02).ok_or_else(crypto_error)?;
    if !ec_tail.is_empty() || ec_ver != [0x01] {
        return Err(crypto_error());
    }
    let (scalar_slice, mut ec_rest) = expect_tag(ec_rest, 0x04).ok_or_else(crypto_error)?;
    let scalar = Zeroizing::new(<[u8; 32]>::try_from(scalar_slice).map_err(|_| crypto_error())?);
    if let Some((p_wrap, next)) = expect_tag(ec_rest, 0xa0) {
        let (inner_curve, inner_tail) = expect_tag(p_wrap, 0x06).ok_or_else(crypto_error)?;
        if inner_curve != P256_OID || !inner_tail.is_empty() {
            return Err(crypto_error());
        }
        ec_rest = next;
    }
    let embedded_public = if let Some((pk_wrap, next)) = expect_tag(ec_rest, 0xa1) {
        let (bits, pk_tail) = expect_tag(pk_wrap, 0x03).ok_or_else(crypto_error)?;
        validate_bit_string(bits)?;
        let (&unused, key_bytes) = bits.split_first().ok_or_else(crypto_error)?;
        if !pk_tail.is_empty() || unused != 0 {
            return Err(crypto_error());
        }
        ec_rest = next;
        Some(decompress_p256_point(key_bytes)?)
    } else {
        None
    };
    ec_rest
        .is_empty()
        .then_some(P256Pkcs8Key { scalar, embedded_public })
        .ok_or_else(crypto_error)
}

fn validate_pkcs8_attributes(mut attrs: &[u8]) -> Result<(), ProxyError> {
    validate_set_ordering(attrs)?;
    while !attrs.is_empty() {
        let (attr, rest) = expect_tag(attrs, 0x30).ok_or_else(crypto_error)?;
        attrs = rest;
        let (oid, after_oid) = expect_tag(attr, 0x06).ok_or_else(crypto_error)?;
        validate_oid(oid)?;
        let (mut vals, tail) = expect_tag(after_oid, 0x31).ok_or_else(crypto_error)?;
        if !tail.is_empty() || vals.is_empty() {
            return Err(crypto_error());
        }
        validate_set_ordering(vals)?;
        while !vals.is_empty() {
            let (_, _, next) = read_der_tlv(vals).ok_or_else(crypto_error)?;
            let len = vals.len().checked_sub(next.len()).ok_or_else(crypto_error)?;
            validate_der_tree(vals.get(..len).ok_or_else(crypto_error)?, 0)?;
            vals = next;
        }
    }
    Ok(())
}

/// Parse an RFC 5958 / RFC 5915 P-256 PKCS#8 private key, accepting uncompressed, compressed
/// (`0x02`/`0x03`), or omitted optional `[1] publicKey` fields while enforcing RFC 5958 §2
/// version/publicKey and `Attributes` schemas.
pub(crate) fn parse_p256_pkcs8(pkcs8: &[u8]) -> Result<P256Pkcs8Key, ProxyError> {
    let (seq, outer_tail) = expect_tag(pkcs8, 0x30).ok_or_else(crypto_error)?;
    let (ver, rest) = expect_tag(seq, 0x02).ok_or_else(crypto_error)?;
    if !outer_tail.is_empty() || (ver != [0x00] && ver != [0x01]) {
        return Err(crypto_error());
    }
    let (alg, rest) = expect_tag(rest, 0x30).ok_or_else(crypto_error)?;
    let (oid, params) = validate_algorithm_id(alg)?;
    let (curve_oid, curve_tail) = params.and_then(|p| expect_tag(p, 0x06)).ok_or_else(crypto_error)?;
    if oid != EC_PUBLIC_KEY_OID || curve_oid != P256_OID || !curve_tail.is_empty() {
        return Err(crypto_error());
    }
    let (priv_octets, mut rest) = expect_tag(rest, 0x04).ok_or_else(crypto_error)?;
    if let Some((attrs, next)) = expect_tag(rest, 0xa0) {
        validate_pkcs8_attributes(attrs)?;
        rest = next;
    }
    let outer_pub = if let Some((bits, next)) = expect_tag(rest, 0x81) {
        validate_bit_string(bits)?;
        let (&unused, key_bytes) = bits.split_first().ok_or_else(crypto_error)?;
        if unused != 0 { return Err(crypto_error()); }
        rest = next;
        Some(decompress_p256_point(key_bytes)?)
    } else {
        None
    };
    if !rest.is_empty() || (ver == [0x01]) != outer_pub.is_some() {
        return Err(crypto_error());
    }
    let inner = parse_ec_private_key(priv_octets)?;
    let embedded_public = match (outer_pub, inner.embedded_public) {
        (Some(a), Some(b)) if a != b => return Err(crypto_error()),
        (Some(a), _) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    Ok(P256Pkcs8Key { scalar: inner.scalar, embedded_public })
}

#[cfg(test)]
mod tests {
    use super::field::{PrimeField, add_mod, bit_at, small_limb, sub_mod};
    use super::{P256, P384, P521, decompress_p256_point};

    fn ref_mul_mod<const N: usize>(a: &[u64; N], b: &[u64; N], p: &[u64; N], bits: usize) -> [u64; N] {
        let mut acc = [0u64; N];
        let mut cur = *a;
        for bit in 0..bits {
            if bit_at(b, bit) { acc = add_mod(&acc, &cur, p); }
            cur = add_mod(&cur, &cur, p);
        }
        acc
    }

    fn ref_pow_mod<const N: usize>(base: &[u64; N], exp: &[u64; N], p: &[u64; N], bits: usize) -> [u64; N] {
        let mut res = small_limb(1);
        let mut cur = *base;
        for bit in 0..bits {
            if bit_at(exp, bit) { res = ref_mul_mod(&res, &cur, p, bits); }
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
        for slot in &mut out { *slot = next_u64(state); }
        if let Some(last) = out.last_mut() { *last &= top_mask; }
        add_mod(&out, &[0u64; N], p)
    }

    fn assert_field_parity<const N: usize, F: PrimeField<N>>(
        field: &F, sqrt_exp: &[u64; N], bits: u16, top_mask: u64, extra: &[[u64; N]],
    ) {
        let (p, nbits) = (field.modulus(), usize::from(bits));
        let (zero, one, two, three, five) = ([0u64; N], small_limb(1), small_limb(2), small_limb(3), small_limb(5));
        let (p_m1, p_m2) = (sub_mod(p, &one, p), sub_mod(p, &two, p));
        let mut u128_max = [0u64; N];
        if let Some(s) = u128_max.first_mut() { *s = u64::MAX; }
        if let Some(s) = u128_max.get_mut(1) { *s = u64::MAX; }
        let mut elems = vec![zero, one, two, five, p_m1, p_m2, small_limb(u64::MAX), u128_max];
        elems.extend_from_slice(extra);
        let mut seed = 0x2026_1227_u64 ^ u64::from(bits);
        for _ in 0..8 { elems.push(rand_elem(&mut seed, p, top_mask)); }
        for a in &elems {
            for b in &elems { assert_eq!(field.mul_mod(a, b), ref_mul_mod(a, b, p, nbits)); }
        }
        let (rand_base, rand_exp) = (rand_elem(&mut seed, p, top_mask), rand_elem(&mut seed, p, top_mask));
        for base in [zero, five, p_m2, rand_base] {
            for exp in [zero, one, two, three, *sqrt_exp, rand_exp] {
                assert_eq!(field.pow_mod(&base, &exp), ref_pow_mod(&base, &exp, p, nbits));
            }
        }
        for base in &elems {
            if *base != zero { assert_eq!(field.pow_mod(base, &p_m1), one); }
        }
    }

    #[test]
    fn fast_field_arithmetic_matches_bitwise_reference_across_all_curves() {
        assert_field_parity(&P256.field, &P256.sqrt_exp, 256, u64::MAX, &[]);
        assert_field_parity(&P384.field, &P384.sqrt_exp, 384, u64::MAX, &[]);
        let p521_adv = [
            0x3333_3333_3333_3333, 0x3333_3333_3333_3333, 0x3333_3333_3333_3333,
            0x3333_3333_3333_3333, 0x3333_3333_3333_3333, 0x3333_3333_3333_3333,
            0x3333_3333_3333_3333, 0x3333_3333_3333_3333, 0x0133,
        ];
        assert_field_parity(&P521.field, &P521.sqrt_exp, 521, 0x01ff, &[p521_adv]);
        assert_eq!(P521.field.mul_mod(&small_limb(5), &p521_adv), small_limb(2));
    }

    #[test]
    fn decompress_p256_round_trips_both_parities_and_x_zero() -> Result<(), Box<dyn std::error::Error>> {
        let mut x0_even = [0u8; 33];
        if let Some(first) = x0_even.first_mut() { *first = 0x02; }
        let mut x0_odd = x0_even;
        if let Some(first) = x0_odd.first_mut() { *first = 0x03; }
        let (dec_even, dec_odd) = (decompress_p256_point(&x0_even)?, decompress_p256_point(&x0_odd)?);
        let expected_y_even = [
            0x66, 0x48, 0x5c, 0x78, 0x0e, 0x2f, 0x83, 0xd7, 0x24, 0x33, 0xbd, 0x5d, 0x84, 0xa0, 0x6b, 0xb6,
            0x54, 0x1c, 0x2a, 0xf3, 0x1d, 0xae, 0x87, 0x17, 0x28, 0xbf, 0x85, 0x6a, 0x17, 0x4f, 0x93, 0xf4,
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
}
