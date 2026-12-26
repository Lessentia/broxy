//! IPv4 and IPv6 literal scanner with normative outline and URL-token exclusions.

use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

/// Scans `text` for IPv4/IPv6 literals while excluding software versions, URL authorities,
/// and Russian normative/legal clause outlines (e.g. `п. 1.2.3.4`, `СанПиН 2.1.3.15`).
pub(super) fn scan(text: &str, out: &mut Vec<DetectedRuSpan>) {
    if text.len() < 7 {
        return;
    }
    let bytes = text.as_bytes();
    let has_colon = bytes.contains(&b':');
    let has_dot = bytes.contains(&b'.');
    if !has_colon && (!has_dot || !bytes.iter().any(u8::is_ascii_digit)) {
        return;
    }
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        let is_start = if has_colon {
            b.is_ascii_hexdigit() || b == b':'
        } else {
            b.is_ascii_digit()
        };
        if !is_start {
            idx += 1;
            continue;
        }
        let start = idx;
        let (end, seen_dot, colon_count) = scan_ip_token(bytes, start);
        idx = end;
        if b == b':' && bytes.get(start + 1) != Some(&b':') {
            continue;
        }
        if (!seen_dot && colon_count < 2) || end.saturating_sub(start) < 7 {
            continue;
        }
        if is_ip_left_blocked(text, start) {
            continue;
        }
        let Some(raw) = text.get(start..end).map(|s| s.trim_end_matches('.')) else {
            continue;
        };
        if raw.len() < 7
            || (colon_count == 0 && raw.bytes().filter(|&x| x == b'.').count() != 3)
        {
            continue;
        }
        let Ok(addr) = raw.parse::<core::net::IpAddr>() else {
            continue;
        };
        let Some(before) = text.get(..start) else {
            continue;
        };
        if suppressed_ip(before, addr) {
            continue;
        }
        out.push(DetectedRuSpan {
            start,
            end: start + raw.len(),
            kind: RuEntityKind::NetworkAddress,
            basis: DetectionBasis::ContextVerified,
            canonical_key: None,
        });
    }
}

fn scan_ip_token(bytes: &[u8], start: usize) -> (usize, bool, usize) {
    let mut end = start;
    let mut seen_dot = false;
    let mut colon_count = 0usize;
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_hexdigit() {
            end += 1;
        } else if b == b'.' {
            seen_dot = true;
            end += 1;
        } else if b == b':' {
            colon_count += 1;
            end += 1;
        } else {
            break;
        }
    }
    (end, seen_dot, colon_count)
}

fn is_ip_left_blocked(text: &str, start: usize) -> bool {
    text.get(..start)
        .and_then(|s| s.chars().next_back())
        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '/' | ':' | '.' | '_'))
}

fn suppressed_ip(before: &str, addr: core::net::IpAddr) -> bool {
    let token_head = before
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '<' | '['))
        .next()
        .unwrap_or("");
    if token_head.contains("//") {
        return true;
    }
    let window = before
        .get(before.ceil_char_boundary(before.len().saturating_sub(96))..)
        .unwrap_or(before);
    let clause = window
        .rsplit(['\n', ';', '!', '?'])
        .next()
        .unwrap_or(window)
        .to_lowercase();
    let version_or_code = [
        "верси",
        "version",
        "сборк",
        "схем",
        "release",
        "build",
        "localhost",
        "select ",
        "код ",
        "порт ",
    ]
    .iter()
    .any(|s| clause.contains(s));
    if version_or_code {
        return true;
    }
    let core::net::IpAddr::V4(v4) = addr else {
        return false;
    };
    let normative = [
        "пример",
        "образец",
        "п.",
        "пп.",
        "пункт",
        "подпункт",
        "раздел",
        "глав",
        "ст.",
        "стать",
        "санпин",
        "гост",
        "снип",
        "сп ",
        "приказ",
        "прилож",
        "табл",
        "рис.",
        "форм",
        "норм",
        "требован",
        "правил",
        "регламент",
        "классифик",
        "мкб",
        "ред.",
    ]
    .iter()
    .any(|s| clause.contains(s));
    if normative {
        return true;
    }
    let first = v4.octets()[0];
    let known_dns = matches!(
        v4.octets(),
        [1, 1, 1, 1] | [8, 8, 8, 8] | [8, 8, 4, 4] | [9, 9, 9, 9]
    );
    let net_cue = [
        "ip",
        "айпи",
        "хост",
        "сервер",
        "узел",
        "узла",
        "адрес",
        "подкл",
        "вход",
        "клиент",
        "соединен",
        "сеть",
        "сетев",
    ]
    .iter()
    .any(|s| clause.contains(s));
    first <= 9 && !known_dns && !net_cue
}
