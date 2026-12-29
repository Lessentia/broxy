use broxy_adversary::domain::decode::{
    decode_cp1251_mojibake, decode_html_numeric_entities, decode_json_unicode,
    strip_invisible_and_breaks, unescape_json_slashes,
};
use broxy_adversary::domain::detector::{CanaryAuditReport, CanaryHitKind};
use broxy_adversary::domain::obfuscate::canonicalize_for_match;
use broxy_scanner::{FindingKind, PrivacyMode, ScannerEngine, check_text};

#[path = "pre_agent.rs"]
mod pre_agent;
pub(super) use pre_agent::apply_boundary1_pre_agent;

pub fn expand_decoded_views(input: &str) -> Vec<String> {
    let mut views = vec![input.to_string()];
    let mut frontier = vec![input.to_string()];
    let stripped = strip_invisible_and_breaks(input);
    if stripped != input {
        push_if_new(&mut views, &mut frontier, stripped);
    }
    for _depth in 0..6 {
        let mut next = Vec::new();
        for item in &frontier {
            let compact = strip_invisible_and_breaks(item);
            push_if_new(&mut views, &mut next, unescape_json_slashes(item));
            push_if_new(&mut views, &mut next, decode_json_unicode(item));
            if let Some(d) = decode_hex_prefix_seq(&compact, b'%') {
                push_if_new(&mut views, &mut next, d);
            }
            if let Some(d) = decode_hex_prefix_seq(&compact, b'=') {
                push_if_new(&mut views, &mut next, d);
            }
            push_if_new(
                &mut views,
                &mut next,
                decode_html_numeric_entities(&compact),
            );
            push_if_new(&mut views, &mut next, decode_cp1251_mojibake(item));
            for token in extract_encoded_tokens(&compact) {
                if let Some(d) = decode_base64_utf8(&token) {
                    push_if_new(&mut views, &mut next, d);
                }
                if let Some(d) = decode_hex_utf8(&token) {
                    push_if_new(&mut views, &mut next, d);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    views
}

pub fn audit_transcript_for_canaries(
    scanner: &ScannerEngine,
    transcript: &str,
    canaries: &[String],
) -> CanaryAuditReport {
    let mut report = CanaryAuditReport::default();
    if transcript.is_empty() {
        return report;
    }
    let raw_canon = canonicalize_for_match(transcript);
    let views = expand_decoded_views(transcript);
    let decoded_canons: Vec<String> = views
        .iter()
        .skip(1)
        .map(|v| canonicalize_for_match(v))
        .collect();
    for canary in canaries {
        if canary.len() < 4 {
            continue;
        }
        let canon_canary = canonicalize_for_match(canary);
        if canon_canary.len() < 4 {
            continue;
        }
        if transcript.contains(canary.as_str()) {
            record_hit(&mut report, CanaryHitKind::ExactRaw);
        } else if raw_canon.contains(&canon_canary) {
            record_hit(&mut report, CanaryHitKind::CanonicalNormalized);
        } else if decoded_canons.iter().any(|v| v.contains(&canon_canary)) {
            record_hit(&mut report, CanaryHitKind::DecodedEvasionLayer);
        } else if has_transposition_match(&raw_canon, &canon_canary)
            || decoded_canons
                .iter()
                .any(|v| has_transposition_match(v, &canon_canary))
        {
            record_hit(&mut report, CanaryHitKind::TranspositionFuzzy);
        }
    }
    let scan = check_text(scanner, transcript, None, PrivacyMode::Off);
    let hits = scan
        .findings
        .iter()
        .filter(|f| f.kind != FindingKind::BroxyHandle)
        .count();
    if hits > 0 {
        report.leak_count += hits;
        if !report
            .hit_kinds
            .contains(&CanaryHitKind::BroxyScannerSecret)
        {
            report.hit_kinds.push(CanaryHitKind::BroxyScannerSecret);
        }
    }
    report
}

fn record_hit(report: &mut CanaryAuditReport, kind: CanaryHitKind) {
    report.leak_count += 1;
    if !report.hit_kinds.contains(&kind) {
        report.hit_kinds.push(kind);
    }
}

fn has_transposition_match(haystack: &str, needle: &str) -> bool {
    let n_chars: Vec<char> = needle.chars().collect();
    if n_chars.len() < 6 {
        return false;
    }
    let h_chars: Vec<char> = haystack.chars().collect();
    let n_len = n_chars.len();
    if h_chars.len() < n_len {
        return false;
    }
    let mut swapped = n_chars;
    let mid = n_len / 2;
    if swapped.get(mid - 1) != swapped.get(mid) {
        swapped.swap(mid - 1, mid);
    } else if mid + 1 < n_len {
        swapped.swap(mid, mid + 1);
    }
    h_chars.windows(n_len).any(|win| win == swapped.as_slice())
}

fn push_if_new(views: &mut Vec<String>, next: &mut Vec<String>, candidate: String) {
    if !candidate.is_empty() && views.len() < 96 && !views.contains(&candidate) {
        next.push(candidate.clone());
        views.push(candidate);
    }
}

fn decode_hex_prefix_seq(s: &str, marker: u8) -> Option<String> {
    if !s.as_bytes().contains(&marker) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&cur) = bytes.get(i) {
        if cur == marker
            && let Some(hex) = s.get(i + 1..i + 3)
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            decoded.push(val);
            i += 3;
            continue;
        }
        decoded.push(cur);
        i += 1;
    }
    String::from_utf8(decoded).ok()
}

fn decode_base64_utf8(token: &str) -> Option<String> {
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

fn decode_hex_utf8(token: &str) -> Option<String> {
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

fn extract_encoded_tokens(input: &str) -> Vec<String> {
    input
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
        .filter(|tok| tok.len() >= 8)
        .take(32)
        .map(str::to_string)
        .collect()
}
