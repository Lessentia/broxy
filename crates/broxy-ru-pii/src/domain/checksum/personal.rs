//! Personal Russian identifiers with mathematical checksums: SNILS (PFR/SFR) and OMS ENP (FFOMS).

use super::{all_same_digit, extract_digits_allowing, is_nonzero_pair, luhn_valid, weighted_sum};

const SNILS_WEIGHTS: [u8; 9] = [9, 8, 7, 6, 5, 4, 3, 2, 1];
/// Official PFR/SFR threshold: numbers `<= 001-001-998` are exempt from checksum verification.
pub const SNILS_LEGACY_CHECKSUM_THRESHOLD: u32 = 1_001_998;

/// Outcome of official PFR/SFR SNILS verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SnilsCheck {
    /// Number exceeds `001-001-998` and matches the official `mod 101` (with `100 -> 00`) check.
    ValidChecksum,
    /// Number is in `000-000-001..=001-001-998`: historical range exempt from checksum rule.
    /// Callers should require explicit SNILS context or canonical formatting before redacting.
    LegacyRangeUnchecked,
    /// Invalid syntax, zero number, or checksum mismatch.
    Invalid,
}

/// Validates a SNILS string (`XXX-XXX-XXX YY`, `XXX-XXX-XXX-YY`, `XXX XXX XXX YY`, or 11 digits).
#[must_use]
pub fn validate_snils(input: &str) -> SnilsCheck {
    let Some(digits) = extract_digits_allowing(input, b"- ") else {
        return SnilsCheck::Invalid;
    };
    let [body @ .., c_hi, c_lo] = digits.as_slice() else {
        return SnilsCheck::Invalid;
    };
    if body.len() != SNILS_WEIGHTS.len() {
        return SnilsCheck::Invalid;
    }
    let num = body_to_u32(body);
    if num == 0 {
        return SnilsCheck::Invalid;
    }
    if num <= SNILS_LEGACY_CHECKSUM_THRESHOLD {
        return SnilsCheck::LegacyRangeUnchecked;
    }
    let expected = compute_snils_check(body);
    let actual = u32::from(*c_hi) * 10 + u32::from(*c_lo);
    if actual == expected {
        SnilsCheck::ValidChecksum
    } else {
        SnilsCheck::Invalid
    }
}

/// Convenience boolean check: returns `true` for checksum-verified SNILS (`ValidChecksum`).
/// When `accept_legacy_range` is true, also accepts `<= 001-001-998` (use with SNILS context).
#[must_use]
pub fn is_valid_snils(input: &str, accept_legacy_range: bool) -> bool {
    match validate_snils(input) {
        SnilsCheck::ValidChecksum => true,
        SnilsCheck::LegacyRangeUnchecked => accept_legacy_range,
        SnilsCheck::Invalid => false,
    }
}

/// Computes the official PFR/SFR 2-digit SNILS check value (`0..=99`) for 9 digits.
/// Implements: `< 100 -> sum`, `100 | 101 -> 00`, `> 101 -> (sum % 101) % 100`.
#[must_use]
pub fn compute_snils_check(body_nine_digits: &[u8]) -> u32 {
    weighted_sum(body_nine_digits, &SNILS_WEIGHTS) % 101 % 100
}

/// Validates a 16-digit Russian OMS Unified Policy Number (ЕНП ОМС, FFOMS Order #79).
/// Allows optional ASCII space/hyphen grouping (`XXXX XXXX XXXX XXXX`).
#[must_use]
pub fn is_valid_oms_enp(input: &str) -> bool {
    let Some(digits) = extract_digits_allowing(input, b" -") else {
        return false;
    };
    let Ok([d0, d1, ..]) = <[u8; 16]>::try_from(digits.as_slice()) else {
        return false;
    };
    if all_same_digit(&digits) || !is_nonzero_pair(d0, d1) {
        return false;
    }
    // FFOMS Order #79 ENP check digit is mathematically equivalent to ISO/IEC 7812-1 Luhn.
    luhn_valid(&digits)
}

fn body_to_u32(body: &[u8]) -> u32 {
    let mut acc = 0u32;
    for &d in body {
        acc = acc * 10 + u32::from(d);
    }
    acc
}
