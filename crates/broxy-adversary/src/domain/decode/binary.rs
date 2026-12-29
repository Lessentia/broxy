pub(super) fn decode_base64_utf8(token: &str) -> Option<String> {
    if token.len() < 8 || !token.len().is_multiple_of(4) {
        return None;
    }
    let mut bytes = Vec::with_capacity(token.len() * 3 / 4);
    for &[q0, q1, q2, q3] in token.as_bytes().as_chunks::<4>().0 {
        let (v0, v1) = (b64_val(q0)?, b64_val(q1)?);
        bytes.push((v0 << 2) | (v1 >> 4));
        if q2 != b'=' {
            let v2 = b64_val(q2)?;
            bytes.push((v1 << 4) | (v2 >> 2));
            if q3 != b'=' {
                let v3 = b64_val(q3)?;
                bytes.push((v2 << 6) | v3);
            }
        }
    }
    String::from_utf8(bytes).ok()
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub(super) fn decode_hex_utf8(token: &str) -> Option<String> {
    if token.len() < 8
        || !token.len().is_multiple_of(2)
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut out = Vec::with_capacity(token.len() / 2);
    for pair in token.as_bytes().as_chunks::<2>().0 {
        out.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
    }
    String::from_utf8(out).ok()
}

pub(super) fn iter_encoded_tokens(input: &str) -> impl Iterator<Item = &str> {
    input
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
        .filter(|tok| tok.len() >= 8)
        .take(32)
}
