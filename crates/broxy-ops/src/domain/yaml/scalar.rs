//! YAML 1.2 core-schema scalar identity (sections 3.2.1.3 and 10.3.2).
//! Keep exact decimal values: rounding a key through f64 can merge distinct mappings.
use saphyr_parser::ScalarStyle;

pub(super) const CORE: &str = "tag:yaml.org,2002:";

pub(super) fn resolve(
    text: &str,
    style: ScalarStyle,
    tag: Option<String>,
) -> Result<(String, String), String> {
    match tag {
        Some(tag) if tag != "!" => {
            let value = match tag.strip_prefix(CORE) {
                Some("int") => integer(text),
                Some("float") => float(text),
                Some("bool") => boolean(text),
                Some("null") => null(text),
                Some("map" | "seq") => None,
                _ => Some(text.to_owned()),
            };
            value
                .map(|v| (tag.clone(), v))
                .ok_or_else(|| format!("invalid {tag} scalar {text:?}"))
        }
        None if style == ScalarStyle::Plain => {
            for (kind, convert) in CONVERSIONS {
                if let Some(value) = convert(text) {
                    return Ok((format!("{CORE}{kind}"), value));
                }
            }
            Ok((format!("{CORE}str"), text.to_owned()))
        }
        Some(_) | None => Ok((format!("{CORE}str"), text.to_owned())),
    }
}

type Conversion = fn(&str) -> Option<String>;
const CONVERSIONS: &[(&str, Conversion)] = &[
    ("null", null),
    ("bool", boolean),
    ("int", integer),
    ("float", float),
];

fn null(text: &str) -> Option<String> {
    matches!(text, "" | "~" | "null" | "Null" | "NULL").then(String::new)
}

fn boolean(text: &str) -> Option<String> {
    match text {
        "true" | "True" | "TRUE" => Some("true".into()),
        "false" | "False" | "FALSE" => Some("false".into()),
        _ => None,
    }
}

fn signed(text: &str) -> (&str, &str) {
    if let Some(rest) = text.strip_prefix('-') {
        ("-", rest)
    } else {
        ("", text.strip_prefix('+').unwrap_or(text))
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Clone, Copy)]
enum Radix {
    Octal,
    Hex,
}

impl Radix {
    const fn base(self) -> u64 {
        match self {
            Self::Octal => 8,
            Self::Hex => 16,
        }
    }

    // 16^7 = 2^28 and 8^9 = 2^27 are both < 10^9, so chunk multiplication
    // stays below 2.7e17 << u64::MAX and carry stays below BASE.
    const fn chunk_len(self) -> usize {
        match self {
            Self::Octal => 9,
            Self::Hex => 7,
        }
    }

    const fn u64_digits(self) -> usize {
        match self {
            Self::Octal => 21,
            Self::Hex => 16,
        }
    }

    fn digit(self, byte: u8) -> Option<u64> {
        let value = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a') + 10,
            b'A'..=b'F' => u64::from(byte - b'A') + 10,
            _ => return None,
        };
        (value < self.base()).then_some(value)
    }
}

fn integer(text: &str) -> Option<String> {
    if let Some(hex) = text.strip_prefix("0x") {
        return radix_to_decimal(hex, Radix::Hex);
    }
    if let Some(octal) = text.strip_prefix("0o") {
        return radix_to_decimal(octal, Radix::Octal);
    }
    let (sign, mag) = signed(text);
    if !digits(mag) {
        return None;
    }
    let mag = mag.trim_start_matches('0');
    Some(if mag.is_empty() {
        "0".into()
    } else {
        format!("{sign}{mag}")
    })
}

// Nine decimal digits per limb (BASE = 10^9) with chunked u64 arithmetic.
fn radix_to_decimal(input: &str, radix: Radix) -> Option<String> {
    const BASE: u64 = 1_000_000_000;
    if input.is_empty() {
        return None;
    }
    let trimmed = input.trim_start_matches('0').as_bytes();
    if trimmed.is_empty() {
        return Some("0".into());
    }
    if trimmed.len() <= radix.u64_digits() {
        let mut value = 0u64;
        for &byte in trimmed {
            value = value * radix.base() + radix.digit(byte)?;
        }
        return Some(value.to_string());
    }
    let mut limbs = Vec::with_capacity(trimmed.len() / radix.chunk_len() + 1);
    for chunk in trimmed.chunks(radix.chunk_len()) {
        let (mult, mut carry) = parse_chunk(chunk, radix)?;
        for limb in &mut limbs {
            let n = u64::from(*limb) * mult + carry;
            *limb = u32::try_from(n % BASE).ok()?;
            carry = n / BASE;
        }
        if carry != 0 {
            limbs.push(u32::try_from(carry).ok()?);
        }
    }
    format_limbs(&limbs)
}

fn parse_chunk(chunk: &[u8], radix: Radix) -> Option<(u64, u64)> {
    let mut mult = 1u64;
    let mut value = 0u64;
    for &byte in chunk {
        value = value * radix.base() + radix.digit(byte)?;
        mult *= radix.base();
    }
    Some((mult, value))
}

fn format_limbs(limbs: &[u32]) -> Option<String> {
    let (&most, rest) = limbs.split_last()?;
    let mut out = String::with_capacity(rest.len().saturating_mul(9).saturating_add(10));
    out.push_str(&most.to_string());
    for &limb in rest.iter().rev() {
        push_nine_digits(&mut out, limb)?;
    }
    Some(out)
}

fn push_nine_digits(out: &mut String, mut value: u32) -> Option<()> {
    let mut buf = [b'0'; 9];
    for slot in buf.iter_mut().rev() {
        *slot = b'0' + u8::try_from(value % 10).ok()?;
        value /= 10;
    }
    out.push_str(core::str::from_utf8(&buf).ok()?);
    Some(())
}

fn float(text: &str) -> Option<String> {
    let (sign, number) = signed(text);
    if matches!(number, ".inf" | ".Inf" | ".INF") {
        return Some(format!("{sign}inf"));
    }
    if matches!(text, ".nan" | ".NaN" | ".NAN") {
        return Some("nan".into());
    }
    let (mantissa, exponent) = number.split_once(['e', 'E']).unwrap_or((number, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all_digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if (whole.is_empty() && fraction.is_empty())
        || !all_digits(whole)
        || !all_digits(fraction)
        || !digits(signed(exponent).1)
    {
        return None;
    }
    let coefficient = format!("{whole}{fraction}");
    let nonzero = coefficient.trim_start_matches('0');
    if nonzero.is_empty() {
        return Some("0".into());
    }
    let normalized = nonzero.trim_end_matches('0');
    let trailing = i128::try_from(nonzero.len() - normalized.len()).ok()?;
    let shift = trailing - i128::try_from(fraction.len()).ok()?;
    Some(format!(
        "{sign}{normalized}e{}",
        shifted_exponent(exponent, shift)?
    ))
}

// The shift is bounded by the input length. A larger exponent keeps its
// original sign; adjust its decimal digits without expanding a power of ten.
fn shifted_exponent(exponent: &str, shift: i128) -> Option<String> {
    let (sign, magnitude) = signed(exponent);
    let mag = magnitude.trim_start_matches('0');
    if mag.is_empty() {
        return Some(shift.to_string());
    }
    if mag.len() <= 30 {
        let n = mag.parse::<i128>().ok()?;
        return Some((shift + if sign.is_empty() { n } else { -n }).to_string());
    }
    let mut carry = if sign.is_empty() { shift } else { -shift };
    let mut reversed = Vec::with_capacity(mag.len() + 1);
    for d in mag.bytes().rev() {
        let n = i128::from(d - b'0') + carry;
        reversed.push(b'0' + u8::try_from(n.rem_euclid(10)).ok()?);
        carry = n.div_euclid(10);
    }
    if carry != 0 {
        reversed.push(b'0' + u8::try_from(carry).ok()?);
    }
    reversed.reverse();
    let adjusted = std::str::from_utf8(&reversed).ok()?.trim_start_matches('0');
    Some(format!("{sign}{adjusted}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ref_radix(input: &str, radix: u32) -> Option<String> {
        const BASE: u32 = 100_000_000;
        if input.is_empty() {
            return None;
        }
        let mut limbs = vec![0u32];
        for digit in input.chars() {
            let mut carry = digit.to_digit(radix)?;
            for limb in &mut limbs {
                let n = *limb * radix + carry;
                *limb = n % BASE;
                carry = n / BASE;
            }
            if carry != 0 {
                limbs.push(carry);
            }
        }
        let mut out = limbs.pop()?.to_string();
        for limb in limbs.iter().rev() {
            out.push_str(&format!("{limb:08}"));
        }
        Some(out)
    }

    #[test]
    fn radix_integers_match_reference_across_boundaries_and_10k_digits() {
        let hex_cases = [
            "0", "000000", "1", "ff", "0000ff", "3b9aca01", "100000000000000",
            "ffffffffffffffff", "10000000000000000", "deadbeef1234567890abcdef",
            "0000000000000000000deadbeef1234567890abcdef",
        ];
        for raw in hex_cases {
            assert_eq!(integer(&format!("0x{raw}")), ref_radix(raw, 16), "0x{raw}");
        }
        let oct_cases = [
            "0", "000000", "7", "777777777777777777777",
            "1000000000000000000000", "777777777777777777777777777777",
        ];
        for raw in oct_cases {
            assert_eq!(integer(&format!("0o{raw}")), ref_radix(raw, 8), "0o{raw}");
        }
        for bad in ["0x", "0o", "0x+1", "0x-1", "0x00g", "0o8", "0o009", "0x_1", "0xé"] {
            assert_eq!(integer(bad), None, "must reject {bad}");
        }
        let huge_hex = "a5f0c319e2".repeat(1000);
        assert_eq!(huge_hex.len(), 10_000);
        assert_eq!(integer(&format!("0x{huge_hex}")), ref_radix(&huge_hex, 16));
        let huge_oct = "7051234607".repeat(1000);
        assert_eq!(integer(&format!("0o{huge_oct}")), ref_radix(&huge_oct, 8));
    }

    #[test]
    fn float_and_plain_scalars_keep_exact_identity() {
        for (raw, expected) in [
            ("1.20", Some("12e-1")), (".12e1", Some("12e-1")), (".5", Some("5e-1")),
            ("5.", Some("5e0")), ("-0.0", Some("0")), ("1e+2", Some("1e2")),
            ("1e-2", Some("1e-2")), (".inf", Some("inf")), ("-.INF", Some("-inf")),
            (".nan", Some("nan")), ("hello", None), ("1.2.3", None), (".", None),
            (".e5", None), ("1e", None), ("", None),
        ] {
            assert_eq!(float(raw).as_deref(), expected, "float({raw:?})");
        }
        assert_eq!(
            resolve("plain-text", ScalarStyle::Plain, None),
            Ok((format!("{CORE}str"), "plain-text".into()))
        );
        assert_eq!(
            resolve("0xdeadbeef1234567890abcdef", ScalarStyle::Plain, None),
            Ok((format!("{CORE}int"), "68915718006847283420593901039".into()))
        );
    }
}
