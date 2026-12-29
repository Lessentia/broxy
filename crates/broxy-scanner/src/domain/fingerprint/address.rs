//! Preserve diagnostic loopback and wildcard binds, not arbitrary peer addresses.
use super::{DetectedSpan, RefKind};
use crate::domain::lex::Left;
use crate::domain::runs::candidates;
use core::net::{Ipv4Addr, Ipv6Addr};

pub(super) fn find(text: &str, cf: &[bool], left: Left, out: &mut Vec<DetectedSpan>) {
    let bytes = text.as_bytes();
    if text.contains('.') {
        find_ipv4((text, cf), left, out);
    }
    if text.contains(':') {
        find_ipv6(text, cf, bytes, left, is_word_byte, out);
    }
}

fn is_word_byte(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || *b == b'_'
}

fn find_ipv4((text, cf): (&str, &[bool]), left: Left, out: &mut Vec<DetectedSpan>) {
    let bytes = text.as_bytes();
    for range in candidates(bytes, 7, |b| b.is_ascii_digit() || b == b'.') {
        let Some(run) = text.get(range.clone()) else {
            continue;
        };
        let mut cursor = range.start;
        for seg in run.split("..") {
            let lead = if cursor > range.start {
                seg.bytes().take_while(|&b| b == b'.').count()
            } else {
                0
            };
            let start = cursor + lead;
            let raw = seg.get(lead..).unwrap_or("").trim_end_matches('.');
            cursor += seg.len() + 2;
            let end = start + raw.len();
            if !emit_ipv4((text, cf), left, (start, end), out) && !cf.is_empty() {
                find_ipv4_cf_subspans((text, cf), left, (start, end), out);
            }
        }
    }
}

fn find_ipv4_cf_subspans(
    (text, cf): (&str, &[bool]),
    left: Left,
    (start, end): (usize, usize),
    out: &mut Vec<DetectedSpan>,
) {
    let mut s = start;
    while s + 7 <= end {
        if s == start || cf.get(s).copied().unwrap_or(false) {
            let max_e = end.min(s + 15);
            let mut matched = None;
            for e in ((s + 7)..=max_e).rev() {
                if (e == end || cf.get(e).copied().unwrap_or(false))
                    && emit_ipv4((text, cf), left, (s, e), out)
                {
                    matched = Some(e);
                    break;
                }
            }
            if let Some(next) = matched {
                s = next;
                continue;
            }
        }
        s += 1;
    }
}

fn emit_ipv4(
    (text, cf): (&str, &[bool]),
    left: Left,
    (start, end): (usize, usize),
    out: &mut Vec<DetectedSpan>,
) -> bool {
    let bytes = text.as_bytes();
    let Some(raw) = text.get(start..end) else {
        return false;
    };
    let Ok(ip) = raw.parse::<Ipv4Addr>() else {
        return false;
    };
    // Exempt only an explicit adjacent version/OID label, never a bare IP or a host value.
    let version = text[..start]
        .strip_suffix(['=', ':'])
        .is_some_and(|prefix| {
            let key = prefix
                .rsplit(|ch: char| !ch.is_alphanumeric() && ch != '_')
                .next();
            matches!(key, Some("version" | "oid" | "release"))
        });
    let cf_left = cf.get(start).copied().unwrap_or(false);
    let cf_right = cf.get(end).copied().unwrap_or(false);
    if version
        || ip.is_loopback()
        || ip.is_unspecified()
        || (!cf_right && bytes.get(end).is_some_and(is_word_byte))
        || (!cf_left
            && ((start == 0 && left.ascii_word())
                || bytes
                    .get(..start)
                    .and_then(|s| s.last())
                    .is_some_and(is_word_byte)))
    {
        return false;
    }
    let [a, b, ..] = ip.octets();
    let kind = if ip.is_private() || ip.is_link_local() || a == 100 && (64..=127).contains(&b) {
        RefKind::Env
    } else {
        RefKind::Secret
    };
    out.push(DetectedSpan {
        start,
        end,
        context_start: start,
        kind,
    });
    true
}

fn find_ipv6(
    text: &str,
    cf: &[bool],
    bytes: &[u8],
    left: Left,
    word: impl Fn(&u8) -> bool,
    out: &mut Vec<DetectedSpan>,
) {
    for range in candidates(bytes, 3, |b| {
        b.is_ascii_hexdigit() || matches!(b, b':' | b'.')
    }) {
        let mut start = range.start;
        let mut end = range.end;
        while end > start && bytes.get(end - 1) == Some(&b'.') {
            end -= 1;
        }
        // Strip a stray single trailing or leading ':' while preserving `::` compression.
        if end > start
            && bytes.get(end - 1) == Some(&b':')
            && (end.checked_sub(2).and_then(|i| bytes.get(i)) != Some(&b':')
                || end
                    .checked_sub(3)
                    .is_some_and(|i| i >= start && bytes.get(i) == Some(&b':')))
        {
            end -= 1;
        }
        if start < end && bytes.get(start) == Some(&b':') && bytes.get(start + 1) != Some(&b':') {
            start += 1;
        }
        let left_word = !cf.get(start).copied().unwrap_or(false)
            && (start == 0 && left.ascii_word()
                || start
                    .checked_sub(1)
                    .and_then(|i| bytes.get(i))
                    .is_some_and(&word));
        if left_word {
            let Some(rel) = text.get(start..end).and_then(|s| s.find(':')) else {
                continue;
            };
            if bytes.get(start + rel + 1) == Some(&b':') {
                continue;
            }
            start += rel + 1;
        }
        if !cf.get(end).copied().unwrap_or(false) && bytes.get(end).is_some_and(&word) {
            let Some(rel) = text.get(start..end).and_then(|s| s.rfind(':')) else {
                continue;
            };
            if rel > 0 && bytes.get(start + rel - 1) == Some(&b':') {
                continue;
            }
            end = start + rel;
        }
        let Some(raw) = text.get(start..end) else {
            continue;
        };
        if !raw.contains(':') {
            continue;
        }
        let Ok(ip) = raw.parse::<Ipv6Addr>() else {
            continue;
        };
        if ip.is_loopback() || ip.is_unspecified() || is_scoped_ident(raw, ip) {
            continue;
        }
        if let Some(zone) = text.get(end..).and_then(|s| s.strip_prefix('%')) {
            let rest = zone
                .trim_start_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'));
            end += 1 + zone.len() - rest.len();
        }
        out.push(DetectedSpan {
            start,
            end,
            context_start: start,
            kind: RefKind::Secret,
        });
    }
}

fn is_scoped_ident(raw: &str, ip: Ipv6Addr) -> bool {
    if raw.bytes().any(|b| b.is_ascii_digit()) || raw.bytes().filter(|&b| b == b':').count() >= 3 {
        return false;
    }
    let [hi, lo, ..] = ip.octets();
    !(matches!(hi, 0xfc | 0xfd | 0xff) || (hi == 0xfe && lo & 0xc0 == 0x80))
}
