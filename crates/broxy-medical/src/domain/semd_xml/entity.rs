//! Decode XML character references exactly once. Never expand DTD entities.

use std::borrow::Cow;

/// On an invalid reference, retain the decoded prefix for the caller's date check.
pub(super) fn decode(raw: &str) -> Result<Cow<'_, str>, String> {
    if !raw.contains('&') {
        return Ok(Cow::Borrowed(raw));
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((prefix, reference)) = rest.split_once('&') {
        out.push_str(prefix);
        let Some((entity, tail)) = reference.split_once(';') else {
            return Err(out);
        };
        let Some(ch) = character(entity) else {
            return Err(out);
        };
        out.push(ch);
        rest = tail;
    }
    out.push_str(rest);
    Ok(Cow::Owned(out))
}

fn character(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        numeric => numeric_reference(numeric.strip_prefix('#')?),
    }
}

fn numeric_reference(reference: &str) -> Option<char> {
    let (digits, radix) = match reference.strip_prefix('x') {
        Some(hex) => (hex, 16),
        None => (reference, 10),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let code = u32::from_str_radix(digits, radix).ok()?;
    if matches!(code, 9 | 10 | 13 | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x10000..=0x10ffff) {
        char::from_u32(code)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn predefined_and_numeric_references_expand_only_once() {
        let decoded = decode("&amp;&lt;&gt;&quot;&apos;&#50;&#x39;&amp;#50;");
        assert_eq!(decoded.as_deref(), Ok("&<>\"'29&#50;"));
        for invalid in [
            "&#;",
            "&#x;",
            "&#0;",
            "&#xD800;",
            "&#x110000;",
            "&external;",
        ] {
            assert!(decode(invalid).is_err(), "{invalid}");
        }
    }
}
