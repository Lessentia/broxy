//! YAML 1.2 core-schema scalar identity (sections 3.2.1.3 and 10.3.2).
//! Keep exact numeric values: rounding a key through f64 can merge distinct mappings.
use saphyr_parser::{ScalarStyle, Tag};
use std::borrow::Cow;

const CORE: &str = "tag:yaml.org,2002:";

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) enum TagKey {
    Str,
    Null,
    Bool,
    Int,
    Float,
    Seq,
    Map,
    Other(String),
}

#[derive(Clone, Copy)]
enum Radix {
    Hex,
    Octal,
}

fn core_tag(suffix: &str) -> Option<TagKey> {
    Some(match suffix {
        "str" => TagKey::Str,
        "null" => TagKey::Null,
        "bool" => TagKey::Bool,
        "int" => TagKey::Int,
        "float" => TagKey::Float,
        "seq" => TagKey::Seq,
        "map" => TagKey::Map,
        _ => return None,
    })
}

impl TagKey {
    pub(super) fn from_tag(tag: &Tag) -> Option<Self> {
        if tag.handle == CORE {
            return Some(
                core_tag(&tag.suffix)
                    .unwrap_or_else(|| Self::Other(format!("{CORE}{}", tag.suffix))),
            );
        }
        if tag.handle.is_empty() && tag.suffix == "!" {
            return None;
        }
        let uri = format!("{}{}", tag.handle, tag.suffix);
        (uri != "!").then(|| match uri.strip_prefix(CORE).and_then(core_tag) {
            Some(key) => key,
            None => Self::Other(uri),
        })
    }

    pub(super) fn as_str(&self) -> &str {
        match self {
            Self::Str => "tag:yaml.org,2002:str",
            Self::Null => "tag:yaml.org,2002:null",
            Self::Bool => "tag:yaml.org,2002:bool",
            Self::Int => "tag:yaml.org,2002:int",
            Self::Float => "tag:yaml.org,2002:float",
            Self::Seq => "tag:yaml.org,2002:seq",
            Self::Map => "tag:yaml.org,2002:map",
            Self::Other(uri) => uri.as_str(),
        }
    }
}

pub(super) fn resolve<'a>(
    text: &'a str,
    style: ScalarStyle,
    tag: Option<&Tag>,
) -> Result<(TagKey, Cow<'a, str>), String> {
    if let Some(tag_key) = tag.and_then(TagKey::from_tag) {
        let value = match tag_key {
            TagKey::Int => integer(text),
            TagKey::Float => float(text),
            TagKey::Bool => boolean(text),
            TagKey::Null => null(text),
            TagKey::Map | TagKey::Seq => None,
            TagKey::Str | TagKey::Other(_) => Some(Cow::Borrowed(text)),
        };
        return match value {
            Some(v) => Ok((tag_key, v)),
            None => Err(format!("invalid {} scalar {text:?}", tag_key.as_str())),
        };
    }
    if tag.is_none() && style == ScalarStyle::Plain {
        if let Some(v) = null(text) {
            return Ok((TagKey::Null, v));
        }
        if let Some(v) = boolean(text) {
            return Ok((TagKey::Bool, v));
        }
        if let Some(v) = integer(text) {
            return Ok((TagKey::Int, v));
        }
        if let Some(v) = float(text) {
            return Ok((TagKey::Float, v));
        }
    }
    Ok((TagKey::Str, Cow::Borrowed(text)))
}

pub(super) fn validate_tagged(text: &str, tag: &Tag) -> Result<(), String> {
    let Some(tag_key) = TagKey::from_tag(tag) else {
        return Ok(());
    };
    let valid = match tag_key {
        TagKey::Int => match (text.strip_prefix("0x"), text.strip_prefix("0o")) {
            (Some(hex), _) => Radix::Hex.valid(hex),
            (_, Some(oct)) => Radix::Octal.valid(oct),
            (None, None) => digits(signed(text).1),
        },
        TagKey::Float => {
            let (sign, num) = signed(text);
            special_float(text, sign, num).is_some() || split_float_parts(num).is_some()
        }
        TagKey::Bool => boolean(text).is_some(),
        TagKey::Null => null(text).is_some(),
        TagKey::Map | TagKey::Seq => false,
        TagKey::Str | TagKey::Other(_) => true,
    };
    valid
        .then_some(())
        .ok_or_else(|| format!("invalid {} scalar {text:?}", tag_key.as_str()))
}

fn null(text: &str) -> Option<Cow<'static, str>> {
    matches!(text, "" | "~" | "null" | "Null" | "NULL").then_some(Cow::Borrowed(""))
}

fn boolean(text: &str) -> Option<Cow<'static, str>> {
    match text {
        "true" | "True" | "TRUE" => Some(Cow::Borrowed("true")),
        "false" | "False" | "FALSE" => Some(Cow::Borrowed("false")),
        _ => None,
    }
}

fn signed(text: &str) -> (&str, &str) {
    match text.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", text.strip_prefix('+').unwrap_or(text)),
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

impl Radix {
    fn valid(self, s: &str) -> bool {
        !s.is_empty()
            && match self {
                Self::Hex => s.bytes().all(|b| b.is_ascii_hexdigit()),
                Self::Octal => s.bytes().all(|b| matches!(b, b'0'..=b'7')),
            }
    }

    // Values in 0..=u128::MAX canonicalize to decimal; larger non-negative integers
    // use lowercase "0x..." hex so hex and octal keys canonicalize in O(L) time.
    fn canonical(self, input: &str) -> Option<Cow<'static, str>> {
        if !self.valid(input) {
            return None;
        }
        let trimmed = input.trim_start_matches('0');
        if trimmed.is_empty() {
            return Some(Cow::Borrowed("0"));
        }
        let (base, limit) = match self {
            Self::Hex => (16, 32),
            Self::Octal => (8, 43),
        };
        if trimmed.len() <= limit
            && let Ok(n) = u128::from_str_radix(trimmed, base)
        {
            return Some(Cow::Owned(n.to_string()));
        }
        Some(Cow::Owned(match self {
            Self::Hex => format!("0x{}", trimmed.to_ascii_lowercase()),
            Self::Octal => octal_to_hex(trimmed),
        }))
    }
}

fn integer(text: &str) -> Option<Cow<'_, str>> {
    if !matches!(text.as_bytes().first(), Some(b'+' | b'-' | b'0'..=b'9')) {
        return None;
    }
    if let Some(hex) = text.strip_prefix("0x") {
        return Radix::Hex.canonical(hex);
    }
    if let Some(octal) = text.strip_prefix("0o") {
        return Radix::Octal.canonical(octal);
    }
    let (sign, raw) = signed(text);
    if !digits(raw) {
        return None;
    }
    let mag = raw.trim_start_matches('0');
    if mag.is_empty() {
        return Some(Cow::Borrowed("0"));
    }
    if sign == "-" {
        return Some(if mag.len() == raw.len() {
            Cow::Borrowed(text)
        } else {
            Cow::Owned(format!("-{mag}"))
        });
    }
    if mag.len() <= 38 || (mag.len() == 39 && mag.parse::<u128>().is_ok()) {
        return Some(Cow::Borrowed(mag));
    }
    Some(Cow::Owned(decimal_to_hex(mag)?))
}

fn push_hex(out: &mut String, value: u64, nibbles: u32) {
    for shift in (0..nibbles).rev() {
        let d = u8::try_from((value >> (shift * 4)) & 0x0f).unwrap_or(0);
        out.push(char::from(if d <= 9 { b'0' + d } else { b'a' + d - 10 }));
    }
}

fn octal_to_hex(trimmed: &str) -> String {
    let bytes = trimmed.as_bytes();
    let rem = bytes.len() % 4;
    let (head, tail) = bytes.split_at(if rem == 0 { 4 } else { rem });
    let mut out = String::with_capacity(2 + (bytes.len() * 3).div_ceil(4));
    out.push_str("0x");
    let fold_oct = |c: &[u8]| {
        c.iter()
            .fold(0u64, |acc, &b| (acc << 3) | u64::from(b - b'0'))
    };
    let lead = fold_oct(head);
    push_hex(&mut out, lead, (64 - lead.leading_zeros()).div_ceil(4));
    for chunk in tail.as_chunks::<4>().0 {
        push_hex(&mut out, fold_oct(chunk), 3);
    }
    out
}

fn decimal_to_hex(trimmed: &str) -> Option<String> {
    let mut limbs: Vec<u64> = vec![0];
    for chunk in trimmed.as_bytes().chunks(19) {
        let factor = 10u128.pow(u32::try_from(chunk.len()).ok()?);
        let mut carry = chunk
            .iter()
            .fold(0u128, |a, &b| a * 10 + u128::from(b - b'0'));
        for limb in &mut limbs {
            let wide = u128::from(*limb) * factor + carry;
            *limb = u64::try_from(wide & u128::from(u64::MAX)).ok()?;
            carry = wide >> 64;
        }
        if carry != 0 {
            limbs.push(u64::try_from(carry).ok()?);
        }
    }
    let top = limbs.pop()?;
    let mut out = String::with_capacity(2 + (limbs.len() + 1) * 16);
    out.push_str("0x");
    push_hex(&mut out, top, (64 - top.leading_zeros()).div_ceil(4));
    for &limb in limbs.iter().rev() {
        push_hex(&mut out, limb, 16);
    }
    Some(out)
}

fn special_float(text: &str, sign: &str, number: &str) -> Option<&'static str> {
    if matches!(number, ".inf" | ".Inf" | ".INF") {
        Some(if sign.is_empty() { "inf" } else { "-inf" })
    } else if matches!(text, ".nan" | ".NaN" | ".NAN") {
        Some("nan")
    } else {
        None
    }
}

fn split_float_parts(number: &str) -> Option<(&str, &str, &str)> {
    let (mantissa, exponent) = number.split_once(['e', 'E']).unwrap_or((number, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let invalid = (whole.is_empty() && fraction.is_empty())
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || !digits(signed(exponent).1);
    (!invalid).then_some((whole, fraction, exponent))
}

fn float(text: &str) -> Option<Cow<'_, str>> {
    let (sign, number) = signed(text);
    if !matches!(number.as_bytes().first(), Some(b'.' | b'0'..=b'9')) {
        return None;
    }
    if let Some(special) = special_float(text, sign, number) {
        return Some(Cow::Borrowed(special));
    }
    let (whole, fraction, exponent) = split_float_parts(number)?;
    let whole_nz = whole.trim_start_matches('0');
    let frac_trim = fraction.trim_end_matches('0');
    if whole_nz.is_empty() && frac_trim.is_empty() {
        return Some(Cow::Borrowed("0"));
    }
    let (head, tail, shift) = if frac_trim.is_empty() {
        let norm = whole_nz.trim_end_matches('0');
        (norm, "", i128::try_from(whole_nz.len() - norm.len()).ok()?)
    } else if whole_nz.is_empty() {
        (
            frac_trim.trim_start_matches('0'),
            "",
            -i128::try_from(frac_trim.len()).ok()?,
        )
    } else {
        (whole_nz, frac_trim, -i128::try_from(frac_trim.len()).ok()?)
    };
    Some(Cow::Owned(format!(
        "{sign}{head}{tail}e{}",
        shifted_exponent(exponent, shift)?
    )))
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
