//! SEC 1 §2.3.4 exact elliptic-curve public-key point validation for NIST P-256, P-384, and P-521.

mod curves;
mod field;
#[cfg(test)]
mod tests;

use super::der::{
    crypto_error, expect_tag, read_der_tlv, validate_algorithm_id, validate_bit_string,
    validate_der_tree, validate_oid, validate_set_ordering,
};
use crate::ProxyError;
use curves::{Curve, P256, P384, P521, curve_rhs, resolve_compressed_y};
use field::{PrimeField, from_be_bytes_lt, to_be_bytes};
use zeroize::Zeroizing;

const EC_PUBLIC_KEY_OID: &[u8] = &[42, 134, 72, 206, 61, 2, 1];
const P256_OID: &[u8] = &[42, 134, 72, 206, 61, 3, 1, 7];
const P384_OID: &[u8] = &[43, 129, 4, 0, 34];
const P521_OID: &[u8] = &[43, 129, 4, 0, 35];

enum PointEncoding {
    Uncompressed,
    CompressedEven,
    CompressedOdd,
}

impl PointEncoding {
    fn parse(prefix: u8) -> Result<Self, ProxyError> {
        match prefix {
            0x04 => Ok(Self::Uncompressed),
            0x02 => Ok(Self::CompressedEven),
            0x03 => Ok(Self::CompressedOdd),
            0x00..=0x01 | 0x05..=0xff => Err(crypto_error()),
        }
    }
}

fn validate_uncompressed_point<const N: usize, F: PrimeField<N>>(
    curve: &Curve<N, F>,
    coords: &[u8],
) -> Result<(), ProxyError> {
    if coords.len() != curve.coord_len * 2 {
        return Err(crypto_error());
    }
    let p = curve.field.modulus();
    let (xb, yb) = coords
        .split_at_checked(curve.coord_len)
        .ok_or_else(crypto_error)?;
    let x = from_be_bytes_lt(xb, p).ok_or_else(crypto_error)?;
    let y = from_be_bytes_lt(yb, p).ok_or_else(crypto_error)?;
    if curve.field.mul_mod(&y, &y) != curve_rhs(curve, &x) {
        return Err(crypto_error());
    }
    Ok(())
}

fn validate_curve_point<const N: usize, F: PrimeField<N>>(
    curve: &Curve<N, F>,
    key_bytes: &[u8],
) -> Result<(), ProxyError> {
    let (&prefix, coords) = key_bytes.split_first().ok_or_else(crypto_error)?;
    match PointEncoding::parse(prefix)? {
        PointEncoding::Uncompressed => validate_uncompressed_point(curve, coords),
        PointEncoding::CompressedEven | PointEncoding::CompressedOdd => {
            let _ = resolve_compressed_y(curve, prefix, coords).ok_or_else(crypto_error)?;
            Ok(())
        }
    }
}

/// Validate and normalize a NIST P-256 point (`0x04`, `0x02`, or `0x03`) into its canonical 65-byte uncompressed form.
pub(crate) fn decompress_p256_point(key_bytes: &[u8]) -> Result<[u8; 65], ProxyError> {
    let (&prefix, coords) = key_bytes.split_first().ok_or_else(crypto_error)?;
    match PointEncoding::parse(prefix)? {
        PointEncoding::Uncompressed => {
            validate_uncompressed_point(&P256, coords)?;
            <[u8; 65]>::try_from(key_bytes).map_err(|_| crypto_error())
        }
        PointEncoding::CompressedEven | PointEncoding::CompressedOdd => {
            let y = resolve_compressed_y(&P256, prefix, coords).ok_or_else(crypto_error)?;
            let mut out = [0u8; 65];
            if let Some(first) = out.first_mut() {
                *first = 0x04;
            }
            if let Some(x_dst) = out.get_mut(1..33) {
                x_dst.copy_from_slice(coords);
            }
            if let Some(y_dst) = out.get_mut(33..65) {
                to_be_bytes(&y, y_dst);
            }
            Ok(out)
        }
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
        let valid_len = match PointEncoding::parse(prefix)? {
            PointEncoding::Uncompressed => coords.len() >= 32 && coords.len().is_multiple_of(2),
            PointEncoding::CompressedEven | PointEncoding::CompressedOdd => coords.len() >= 16,
        };
        valid_len.then_some(()).ok_or_else(crypto_error)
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
        .then_some(P256Pkcs8Key {
            scalar,
            embedded_public,
        })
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
            let len = vals
                .len()
                .checked_sub(next.len())
                .ok_or_else(crypto_error)?;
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
    let (curve_oid, curve_tail) = params
        .and_then(|p| expect_tag(p, 0x06))
        .ok_or_else(crypto_error)?;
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
        if unused != 0 {
            return Err(crypto_error());
        }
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
    Ok(P256Pkcs8Key {
        scalar: inner.scalar,
        embedded_public,
    })
}
