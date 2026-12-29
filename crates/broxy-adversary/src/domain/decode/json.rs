/// Unescapes one layer of JSON string escaping (`\"`, `\\`, `\n`, `\r`, `\t`).
#[must_use]
pub fn unescape_json_slashes(s: &str) -> String {
    if !s.contains('\\') {
        return String::new();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    let mut changed = false;
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            match next {
                '"' => {
                    out.push('"');
                    changed = true;
                }
                '\\' => {
                    out.push('\\');
                    changed = true;
                }
                'n' => {
                    out.push('\n');
                    changed = true;
                }
                'r' => {
                    out.push('\r');
                    changed = true;
                }
                't' => {
                    out.push('\t');
                    changed = true;
                }
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            continue;
        }
        out.push(ch);
    }
    if changed { out } else { String::new() }
}

/// Encodes characters using JSON `\uXXXX` escapes.
#[must_use]
pub fn encode_json_unicode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 4);
    for (idx, ch) in s.chars().enumerate() {
        let code = u32::from(ch);
        if (idx.is_multiple_of(2) || !ch.is_ascii()) && code <= 0xFFFF {
            out.push_str(&format!("\\u{code:04x}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Decodes JSON `\uXXXX` escapes inside arbitrary text.
#[must_use]
pub fn decode_json_unicode(s: &str) -> String {
    if !s.contains("\\u") && !s.contains("\\U") {
        return String::new();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(pair) = bytes.get(i..i + 2)
            && matches!(pair, [b'\\', b'u' | b'U'])
            && let Some(hex_str) = s.get(i + 2..i + 6)
            && let Ok(val) = u32::from_str_radix(hex_str, 16)
            && let Some(ch) = char::from_u32(val)
        {
            out.push(ch);
            i += 6;
            continue;
        }
        let Some(ch) = s.get(i..).and_then(|rest| rest.chars().next()) else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
