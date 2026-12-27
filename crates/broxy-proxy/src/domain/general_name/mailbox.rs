use super::{ProxyError, crypto_error, valid_dns};
use core::net::Ipv6Addr;

fn is_rfc5322_atext(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

/// RFC 5321 §4.1.2 `Quoted-string = DQUOTE *QcontentSMTP DQUOTE` (empty `""` allowed).
fn is_quoted_local_part(local: &str) -> bool {
    let Some(inner) = local.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    let mut escaped = false;
    for b in inner.bytes() {
        if escaped {
            if !(0x20..=0x7e).contains(&b) {
                return false;
            }
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' || !(0x20..=0x7e).contains(&b) {
            return false;
        }
    }
    !escaped
}

/// RFC 5321 §4.1.3 `IPv4-address-literal = Snum 3("." Snum); Snum = 1*3DIGIT` (0..=255, leading zeros allowed).
fn valid_smtp_ipv4(lit: &str) -> bool {
    let mut count: usize = 0;
    for part in lit.split('.') {
        if !(1..=3).contains(&part.len())
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.parse::<u8>().is_err()
        {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn valid_mailbox_domain(domain: &str) -> bool {
    if let Some(lit) = domain.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if valid_smtp_ipv4(lit) {
            return true;
        }
        if let Some((tag, addr)) = lit.split_once(':') {
            return tag.eq_ignore_ascii_case("IPv6") && addr.parse::<Ipv6Addr>().is_ok();
        }
        return false;
    }
    !domain.starts_with('.') && valid_dns(domain)
}

pub(super) fn validate_rfc822_constraint(val: &[u8]) -> Result<(), ProxyError> {
    let text = core::str::from_utf8(val).map_err(|_| crypto_error())?;
    if text.is_empty() || !text.is_ascii() {
        return Err(crypto_error());
    }
    if let Some((local, domain)) = text.rsplit_once('@') {
        let dot_atom = !local.is_empty()
            && local
                .split('.')
                .all(|atom| !atom.is_empty() && atom.bytes().all(is_rfc5322_atext));
        let local_ok = local.len() <= 64 && (dot_atom || is_quoted_local_part(local));
        if !local_ok || !valid_mailbox_domain(domain) {
            return Err(crypto_error());
        }
    } else if !valid_dns(text.strip_prefix('.').unwrap_or(text)) {
        return Err(crypto_error());
    }
    Ok(())
}
