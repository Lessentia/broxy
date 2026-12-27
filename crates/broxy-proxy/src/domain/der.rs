//! Strict ASN.1 DER primitives and RFC 5280 sub-structure validators (zero I/O or clocks).

use crate::ProxyError;

mod time;
pub(crate) use time::parse_x509_time;
use time::validate_generalized_time_der;

pub(crate) fn crypto_error() -> ProxyError {
    ProxyError::Io("certificate or private key operation failed".into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DerTag {
    pub(crate) first: u8,
    pub(crate) high: Option<u64>,
}

impl DerTag {
    pub(crate) fn constructed(self) -> bool {
        self.first & 0x20 != 0
    }
    pub(crate) fn is_short(self, expected: u8) -> bool {
        self.high.is_none() && self.first == expected
    }
}

/// Read one strict DER TLV (supports ITU-T X.690 high-tag-number form; rejects indefinite/non-minimal lengths).
pub(crate) fn read_der_tlv(input: &[u8]) -> Option<(DerTag, &[u8], &[u8])> {
    let (&first, mut rest) = input.split_first()?;
    let high = if first & 0x1f == 0x1f {
        if rest.first().copied() == Some(0x80) {
            return None;
        }
        let (mut number, mut idx) = (0u64, 0usize);
        loop {
            let &b = rest.get(idx)?;
            idx += 1;
            number = number.checked_mul(128)?.checked_add(u64::from(b & 0x7f))?;
            if b & 0x80 == 0 {
                break;
            }
            if idx >= 9 {
                return None;
            }
        }
        if number < 31 {
            return None;
        }
        rest = rest.get(idx..)?;
        Some(number)
    } else {
        None
    };
    let (&len_byte, rest) = rest.split_first()?;
    let (len, rest) = if len_byte < 0x80 {
        (usize::from(len_byte), rest)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > core::mem::size_of::<usize>() {
            return None;
        }
        let (len_bytes, tail) = rest.split_at_checked(count)?;
        if len_bytes.first().copied() == Some(0) {
            return None;
        }
        let mut len: usize = 0;
        for &b in len_bytes {
            len = len.checked_mul(256)?.checked_add(usize::from(b))?;
        }
        if len < 0x80 {
            return None;
        }
        (len, tail)
    };
    let (value, tail) = rest.split_at_checked(len)?;
    Some((DerTag { first, high }, value, tail))
}

pub(crate) fn expect_tag(input: &[u8], expected: u8) -> Option<(&[u8], &[u8])> {
    let (tag, value, rest) = read_der_tlv(input)?;
    tag.is_short(expected).then_some((value, rest))
}

pub(crate) fn validate_boolean(bytes: &[u8]) -> Result<(), ProxyError> {
    (bytes == [0x00] || bytes == [0xff])
        .then_some(())
        .ok_or_else(crypto_error)
}

pub(crate) fn validate_integer(bytes: &[u8]) -> Result<(), ProxyError> {
    let (&first, rest) = bytes.split_first().ok_or_else(crypto_error)?;
    if let Some(&second) = rest.first()
        && ((first == 0x00 && second & 0x80 == 0) || (first == 0xff && second & 0x80 != 0))
    {
        return Err(crypto_error());
    }
    Ok(())
}

pub(crate) fn validate_non_negative_integer(bytes: &[u8]) -> Result<(), ProxyError> {
    validate_integer(bytes)?;
    (bytes.first().copied().unwrap_or(0x80) < 0x80)
        .then_some(())
        .ok_or_else(crypto_error)
}

/// Validate OID per ITU-T X.690 §8.19 (all subidentifiers including multi-byte first arc & UUID arcs).
pub(crate) fn validate_oid(bytes: &[u8]) -> Result<(), ProxyError> {
    if bytes.is_empty() {
        return Err(crypto_error());
    }
    let mut rest = bytes;
    while !rest.is_empty() {
        if rest.first().copied() == Some(0x80) {
            return Err(crypto_error());
        }
        let mut idx: usize = 0;
        loop {
            let &b = rest.get(idx).ok_or_else(crypto_error)?;
            idx += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        rest = rest.get(idx..).ok_or_else(crypto_error)?;
    }
    Ok(())
}

/// Validate canonical DER base-10 NR3 `REAL` body per ITU-T X.690 §11.3.2.
fn validate_real_decimal_der(rest: &[u8]) -> Result<(), ProxyError> {
    let text = core::str::from_utf8(rest).map_err(|_| crypto_error())?;
    let (mant, exp) = text.split_once(".E").ok_or_else(crypto_error)?;
    let digits = mant.strip_prefix('-').unwrap_or(mant);
    let mant_ok = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.starts_with('0')
        && !digits.ends_with('0');
    let exp_ok = exp == "+0" || {
        let e = exp.strip_prefix('-').unwrap_or(exp);
        !e.is_empty() && !e.starts_with('0') && e.bytes().all(|b| b.is_ascii_digit())
    };
    (mant_ok && exp_ok).then_some(()).ok_or_else(crypto_error)
}

/// Validate canonical DER `REAL` (tag `0x09`) per ITU-T X.690 §§8.5 & 11.3.
fn validate_real_der(val: &[u8]) -> Result<(), ProxyError> {
    let Some((&hdr, rest)) = val.split_first() else {
        return Ok(());
    };
    if hdr & 0x80 != 0 {
        if (hdr & 0x3c) != 0 {
            return Err(crypto_error());
        }
        let (exp_len, exp_rest) = match hdr & 0x03 {
            3 => {
                let (&n, tail) = rest.split_first().ok_or_else(crypto_error)?;
                if n < 4 {
                    return Err(crypto_error());
                }
                (usize::from(n), tail)
            }
            low => (usize::from(low) + 1, rest),
        };
        let (exp, mantissa) = exp_rest
            .split_at_checked(exp_len)
            .ok_or_else(crypto_error)?;
        validate_integer(exp)?;
        let ok = mantissa.first().is_some_and(|&b| b != 0)
            && mantissa.last().is_some_and(|&b| b & 1 == 1);
        return ok.then_some(()).ok_or_else(crypto_error);
    }
    if hdr & 0x40 != 0 {
        return (rest.is_empty() && matches!(hdr, 0x40..=0x43))
            .then_some(())
            .ok_or_else(crypto_error);
    }
    if hdr == 0x03 {
        return validate_real_decimal_der(rest);
    }
    Err(crypto_error())
}

pub(crate) fn validate_bit_string(bytes: &[u8]) -> Result<(), ProxyError> {
    let (&unused, payload) = bytes.split_first().ok_or_else(crypto_error)?;
    if unused > 7 || (payload.is_empty() && unused != 0) {
        return Err(crypto_error());
    }
    if let Some(&last) = payload.last()
        && unused > 0
        && last & ((1u8 << unused) - 1) != 0
    {
        return Err(crypto_error());
    }
    Ok(())
}

pub(crate) fn is_numeric_byte(b: u8) -> bool {
    b.is_ascii_digit() || b == b' '
}

pub(crate) fn is_printable_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

pub(crate) fn validate_set_ordering(mut set_bytes: &[u8]) -> Result<(), ProxyError> {
    let mut prev: Option<&[u8]> = None;
    while !set_bytes.is_empty() {
        let (_, _, rest) = read_der_tlv(set_bytes).ok_or_else(crypto_error)?;
        let elem_len = set_bytes
            .len()
            .checked_sub(rest.len())
            .ok_or_else(crypto_error)?;
        let elem = set_bytes.get(..elem_len).ok_or_else(crypto_error)?;
        if let Some(p) = prev
            && p > elem
        {
            return Err(crypto_error());
        }
        prev = Some(elem);
        set_bytes = rest;
    }
    Ok(())
}

/// Recursively validate a strict DER TLV sequence (tags, lengths, and primitive syntax).
/// Per ITU-T X.690 §10.2 universal primitive types cannot be constructed in DER.
pub(crate) fn validate_der_tree(mut input: &[u8], depth: u8) -> Result<(), ProxyError> {
    if depth > 32 {
        return Err(crypto_error());
    }
    while !input.is_empty() {
        let (tag, val, rest) = read_der_tlv(input).ok_or_else(crypto_error)?;
        let raw_len = input
            .len()
            .checked_sub(rest.len())
            .ok_or_else(crypto_error)?;
        let raw_tlv = input.get(..raw_len).ok_or_else(crypto_error)?;
        input = rest;
        if tag.constructed() {
            let universal = tag.first & 0xc0 == 0x00;
            let allowed =
                tag.high.is_none() && matches!(tag.first, 0x28 | 0x2b | 0x30 | 0x31 | 0x3d);
            if universal && !allowed {
                return Err(crypto_error());
            }
            validate_der_tree(val, depth + 1)?;
        } else if tag.high.is_none() {
            match tag.first {
                0x00 | 0x08 | 0x0b | 0x0f | 0x10 | 0x11 | 0x1d => return Err(crypto_error()),
                0x01 => validate_boolean(val)?,
                0x02 | 0x0a => validate_integer(val)?,
                0x03 => validate_bit_string(val)?,
                0x05 if !val.is_empty() => return Err(crypto_error()),
                0x06 | 0x0d => validate_oid(val)?,
                0x09 => validate_real_der(val)?,
                0x0c if core::str::from_utf8(val).is_err() => return Err(crypto_error()),
                0x12 if !val.iter().all(|&b| is_numeric_byte(b)) => return Err(crypto_error()),
                0x13 if !val.iter().all(|&b| is_printable_byte(b)) => return Err(crypto_error()),
                0x14 | 0x1c | 0x1e
                    if super::general_name::decode_dn_string(tag.first, val).is_none() =>
                {
                    return Err(crypto_error());
                }
                0x16 if !val.is_ascii() => return Err(crypto_error()),
                0x17 => {
                    let (_, tail) = parse_x509_time(raw_tlv).ok_or_else(crypto_error)?;
                    if !tail.is_empty() {
                        return Err(crypto_error());
                    }
                }
                0x18 => validate_generalized_time_der(val)?,
                0x1a if !val.iter().all(|&b| (0x20..=0x7e).contains(&b)) => {
                    return Err(crypto_error());
                }
                _ => (),
            }
        } else if tag.first == 0x1f && !matches!(tag.high, Some(31..=36)) {
            return Err(crypto_error());
        }
    }
    Ok(())
}

pub(crate) fn validate_algorithm_id(bytes: &[u8]) -> Result<(&[u8], Option<&[u8]>), ProxyError> {
    let (oid, rest) = expect_tag(bytes, 0x06).ok_or_else(crypto_error)?;
    validate_oid(oid)?;
    if rest.is_empty() {
        return Ok((oid, None));
    }
    let (_tag, _val, tail) = read_der_tlv(rest).ok_or_else(crypto_error)?;
    if !tail.is_empty() {
        return Err(crypto_error());
    }
    validate_der_tree(rest, 0)?;
    Ok((oid, Some(rest)))
}

pub(crate) fn validate_name(mut bytes: &[u8]) -> Result<(), ProxyError> {
    while !bytes.is_empty() {
        let (mut rdn, rest_name) = expect_tag(bytes, 0x31).ok_or_else(crypto_error)?;
        if rdn.is_empty() {
            return Err(crypto_error());
        }
        validate_set_ordering(rdn)?;
        while !rdn.is_empty() {
            let (ava, rest_rdn) = expect_tag(rdn, 0x30).ok_or_else(crypto_error)?;
            let (oid, val_tlv) = expect_tag(ava, 0x06).ok_or_else(crypto_error)?;
            validate_oid(oid)?;
            let (_, _, tail) = read_der_tlv(val_tlv).ok_or_else(crypto_error)?;
            if !tail.is_empty() {
                return Err(crypto_error());
            }
            validate_der_tree(val_tlv, 0)?;
            rdn = rest_rdn;
        }
        bytes = rest_name;
    }
    Ok(())
}
