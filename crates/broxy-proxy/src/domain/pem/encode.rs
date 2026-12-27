use super::{ProxyError, ct_range_mask};

/// Constant-time branchless RFC 4648 Base64 sextet-to-ASCII encoder (no secret-indexed lookup table).
fn b64_char_ct(sextet: u8) -> u8 {
    let m_up = ct_range_mask(sextet, 0, 25);
    let m_lo = ct_range_mask(sextet, 26, 51);
    let m_dg = ct_range_mask(sextet, 52, 61);
    let m_pl = ct_range_mask(sextet, 62, 62);
    let m_sl = ct_range_mask(sextet, 63, 63);
    (m_up & sextet.wrapping_add(b'A'))
        | (m_lo & sextet.wrapping_sub(26).wrapping_add(b'a'))
        | (m_dg & sextet.wrapping_sub(52).wrapping_add(b'0'))
        | (m_pl & b'+')
        | (m_sl & b'/')
}

/// Encode DER bytes into canonical RFC 7468 LF PEM with constant-time 64-character base64 lines.
pub(crate) fn encode_pem(label: &str, der: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::with_capacity(der.len() * 4 / 3 + label.len() * 2 + 64);
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    for row in der.chunks(48) {
        for triplet in row.chunks(3) {
            let Some(&a) = triplet.first() else { continue };
            let b = triplet.get(1).copied().unwrap_or(0);
            let c = triplet.get(2).copied().unwrap_or(0);
            out.push(b64_char_ct(a >> 2));
            out.push(b64_char_ct(((a & 3) << 4) | (b >> 4)));
            out.push(if triplet.len() > 1 {
                b64_char_ct(((b & 15) << 2) | (c >> 6))
            } else {
                b'='
            });
            out.push(if triplet.len() > 2 {
                b64_char_ct(c & 63)
            } else {
                b'='
            });
        }
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    Ok(out)
}
