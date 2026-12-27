//! Allocation-free streaming structural novelty sketch for `Window::select_middle`.

use std::collections::HashMap;

use super::super::diagnostics::is_error_line;
use super::super::triage::{classify_progress, go_run_name};

pub(super) const NOVEL_MIDDLE_CAP: usize = 48 * 1024;
pub(super) const MAX_NOVEL_JUMPS: usize = 256;
const MAX_TEMPLATE_BUCKETS: usize = 4_096;
const PROGRESS_TAG: u64 = 0x5052_4f47_5245_5353;
const WRAP_CHARS: &[char] = &['(', ')', '[', ']', '{', '}', '"', '\''];

#[derive(Default)]
pub(super) struct TemplateSketch {
    templates: HashMap<u64, u16>,
}

impl TemplateSketch {
    pub(super) fn observe(&mut self, raw: &str) {
        let _ = self.observe_is_novel(raw);
    }

    pub(super) fn observe_is_novel(&mut self, raw: &str) -> bool {
        if raw.trim().is_empty() {
            return false;
        }
        let key = template_hash(raw);
        if let Some(count) = self.templates.get_mut(&key) {
            *count = count.saturating_add(1);
            return false;
        }
        self.templates.len() < MAX_TEMPLATE_BUCKETS && self.templates.insert(key, 1).is_none()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevRole {
    None,
    DiscreteStatus,
    VolatileId,
}

fn fnv_bytes(h: &mut u64, data: &[u8]) {
    for &b in data {
        *h = (*h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn template_hash(raw: &str) -> u64 {
    if let Some(parsed) = classify_progress(raw) {
        let base = PROGRESS_TAG ^ parsed.kind.bucket_id();
        return parsed
            .duration_ns
            .map_or(base, |ns| base ^ (u64::from(duration_decade_ns(ns)) << 8));
    }
    if go_run_name(raw).is_some() {
        return PROGRESS_TAG ^ 12;
    }
    if let Some(decade) = parse_go_pass_decade(raw) {
        return PROGRESS_TAG ^ 13 ^ (u64::from(decade) << 8);
    }
    hash_skeleton(raw)
}

fn parse_go_pass_decade(raw: &str) -> Option<u8> {
    let line = raw.strip_suffix('\n')?.trim_end_matches('\r');
    let (name, dur) = line.strip_prefix("--- PASS: ")?.split_once(' ')?;
    let inner = (!name.is_empty() && !line.contains("{{ref:") && !is_error_line(line))
        .then(|| dur.strip_prefix('(')?.strip_suffix(')'))??;
    let (neg, decade) = parse_duration_decade(inner)?;
    (!neg && inner.ends_with('s')).then_some(decade)
}

fn hash_skeleton(raw: &str) -> u64 {
    let mut rest = strip_leading_timestamp(raw.trim());
    let (mut h, mut has_ref, mut prev_role) = (0xcbf2_9ce4_8422_2325u64, false, PrevRole::None);
    while let Some(trimmed) = Some(rest.trim_start()).filter(|s| !s.is_empty()) {
        fnv_bytes(&mut h, b" ");
        if let Some(after) = strip_bracket_percent(trimmed) {
            fnv_bytes(&mut h, b"[#%]");
            prev_role = PrevRole::None;
            rest = after;
            continue;
        }
        let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let token = trimmed.get(..end).unwrap_or(trimmed);
        rest = trimmed.get(end..).unwrap_or("");
        if token.contains("{{ref:") {
            has_ref = true;
            hash_ref_token(&mut h, token);
            prev_role = PrevRole::None;
        } else {
            for (idx, part) in token.split([',', ';']).enumerate() {
                if idx > 0 {
                    fnv_bytes(&mut h, b",");
                    prev_role = PrevRole::None;
                }
                let core = part.trim_matches(WRAP_CHARS);
                if !core.is_empty() {
                    hash_core(&mut h, core, &mut prev_role);
                }
            }
        }
    }
    fnv_bytes(&mut h, &[u8::from(has_ref)]);
    h
}

fn hash_ref_token(h: &mut u64, mut rest: &str) {
    while let Some((before, after_open)) = rest.split_once("{{ref:") {
        hash_ident_digits(h, before);
        let Some((inner, after_close)) = after_open.split_once("}}") else {
            return fnv_bytes(h, b"{{ref:}}");
        };
        fnv_bytes(h, b"{{ref:");
        fnv_bytes(h, inner.split('_').next().unwrap_or("").as_bytes());
        fnv_bytes(h, b"}}");
        rest = after_close;
    }
    hash_ident_digits(h, rest);
}

fn hash_core(h: &mut u64, core: &str, prev_role: &mut PrevRole) {
    match std::mem::replace(prev_role, PrevRole::None) {
        PrevRole::DiscreteStatus if is_discrete_value(core) => {
            return fnv_bytes(h, core.as_bytes());
        }
        PrevRole::DiscreteStatus => return hash_value(h, core),
        PrevRole::VolatileId => return fnv_bytes(h, b"#"),
        PrevRole::None => {}
    }
    if is_timestamp_token(core) {
        fnv_bytes(h, b"<TS>");
    } else if let Some(key) = core.strip_suffix(':') {
        hash_ident_digits(h, key);
        fnv_bytes(h, b":");
        *prev_role = key_role(key);
    } else if core == "HTTP" || core.starts_with("HTTP/") {
        fnv_bytes(h, core.as_bytes());
        *prev_role = PrevRole::DiscreteStatus;
    } else if !try_hash_kv(h, core, '=') && !try_hash_kv(h, core, ':') {
        hash_value(h, core);
    }
}

fn try_hash_kv(h: &mut u64, core: &str, sep: char) -> bool {
    let Some((key, val)) = core.split_once(sep) else {
        return false;
    };
    if !is_key_ident(key) || val.is_empty() {
        return false;
    }
    hash_ident_digits(h, key);
    fnv_bytes(h, if sep == '=' { b"=" } else { b":" });
    let inner = val.trim_matches(WRAP_CHARS);
    match key_role(key) {
        PrevRole::VolatileId => fnv_bytes(h, b"#"),
        PrevRole::DiscreteStatus if is_discrete_value(inner) => fnv_bytes(h, inner.as_bytes()),
        PrevRole::DiscreteStatus | PrevRole::None => hash_value(h, inner),
    }
    true
}

fn hash_value(h: &mut u64, val: &str) {
    if let Some(tag) = fixed_token_tag(val) {
        fnv_bytes(h, tag);
    } else if let Some((neg, decade)) = parse_duration_decade(val) {
        if neg {
            fnv_bytes(h, b"-");
        }
        fnv_bytes(h, &[b'<', b'D', b'U', b'R', b':', decade, b'>']);
    } else if let Some(sign) = val.strip_suffix('%').and_then(classify_number_tag) {
        fnv_bytes(h, sign);
        fnv_bytes(h, b"%");
    } else if let Some(sign) = classify_number_tag(val) {
        fnv_bytes(h, sign);
    } else {
        hash_ident_digits(h, val);
    }
}

fn hash_ident_digits(h: &mut u64, s: &str) {
    let mut in_digits = false;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            if !in_digits {
                fnv_bytes(h, b"#");
                in_digits = true;
            }
        } else {
            in_digits = false;
            fnv_bytes(h, &[b]);
        }
    }
}

fn key_role(key: &str) -> PrevRole {
    const VOLATILE: &str =
        "req_id|request_id|trace_id|span_id|correlation_id|pid|tid|worker|shard|seq|id|uid|gid";
    const DISCRETE: &str = "status|http_status|status_code|code|exit_code|exit|rc|errno|level|severity|state|result|outcome";
    if VOLATILE.split('|').any(|k| key.eq_ignore_ascii_case(k)) {
        PrevRole::VolatileId
    } else if DISCRETE.split('|').any(|k| key.eq_ignore_ascii_case(k)) {
        PrevRole::DiscreteStatus
    } else {
        PrevRole::None
    }
}

fn strip_leading_timestamp(s: &str) -> &str {
    let Some((first, rest)) = s.split_once(char::is_whitespace) else {
        return s;
    };
    let inner = first.trim_matches(['[', ']']);
    if !is_timestamp_token(inner) {
        return s;
    }
    let after = rest.trim_start();
    if inner.len() == 10
        && matches_mask(inner.as_bytes(), b"####-##-##")
        && let Some((second, tail)) = after.split_once(char::is_whitespace)
        && matches_mask(second.trim_matches(['[', ']']).as_bytes(), b"##:##:##")
    {
        return tail.trim_start();
    }
    after
}

fn strip_bracket_percent(s: &str) -> Option<&str> {
    let (inner, after) = s.strip_prefix('[')?.split_once("%]")?;
    let digits = inner.trim_start_matches(' ');
    let ok = digits.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && digits.bytes().any(|b| b.is_ascii_digit());
    (ok && (after.is_empty() || after.starts_with(char::is_whitespace))).then_some(after)
}

fn is_key_ident(k: &str) -> bool {
    let b = k.as_bytes();
    (1..=32).contains(&b.len())
        && b.first()
            .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

fn is_discrete_value(v: &str) -> bool {
    (1..=16).contains(&v.len())
        && fixed_token_tag(v).is_none()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
}

fn split_decimal(s: &str) -> Option<(&str, &str)> {
    let (w, f) = s.split_once('.').unwrap_or((s, ""));
    let ok = !w.is_empty() && (!s.contains('.') || !f.is_empty());
    (ok && w.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit())).then_some((w, f))
}

fn parse_duration_decade(val: &str) -> Option<(bool, u8)> {
    let (neg, body) = val.strip_prefix('-').map_or((false, val), |r| (true, r));
    let (num, unit_ns) = [
        ("ms", 1_000_000u64),
        ("ns", 1),
        ("us", 1_000),
        ("µs", 1_000),
        ("s", 1_000_000_000),
    ]
    .into_iter()
    .find_map(|(u, s)| Some((body.strip_suffix(u)?, s)))?;
    let (w, f) = split_decimal(num)?;
    let init = w.parse::<u64>().unwrap_or(u64::MAX).saturating_mul(unit_ns);
    let (ns, _) = f.bytes().fold((init, unit_ns / 10), |(acc, scale), b| {
        (
            acc.saturating_add(u64::from(b - b'0').saturating_mul(scale)),
            scale / 10,
        )
    });
    Some((neg, duration_decade_ns(ns)))
}

fn duration_decade_ns(ns: u64) -> u8 {
    let idx = [
        1_000_000u64,
        10_000_000,
        100_000_000,
        1_000_000_000,
        10_000_000_000,
    ]
    .partition_point(|&t| ns >= t);
    b'0' + u8::try_from(idx).unwrap_or(5)
}

fn classify_number_tag(val: &str) -> Option<&'static [u8]> {
    let (neg, body) = val
        .strip_prefix('-')
        .map_or((false, val.strip_prefix('+').unwrap_or(val)), |r| (true, r));
    let (w, f) = split_decimal(body)?;
    Some(if w.bytes().chain(f.bytes()).all(|b| b == b'0') {
        b"0"
    } else if neg {
        b"-#"
    } else {
        b"+#"
    })
}

fn fixed_token_tag(s: &str) -> Option<&'static [u8]> {
    if is_timestamp_token(s) {
        return Some(b"<TS>");
    }
    let hex_body = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"));
    if hex_body.is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Some(b"0x#");
    }
    let b = s.as_bytes();
    if b.len() == 36 && matches_mask(b, b"????????-????-????-????-????????????") {
        return Some(b"<UUID>");
    }
    (b.len() >= 12
        && b.iter().all(u8::is_ascii_hexdigit)
        && b.iter().any(u8::is_ascii_digit)
        && b.iter().any(u8::is_ascii_alphabetic))
    .then_some(b"<HEX>")
}

fn is_timestamp_token(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() == 10 && matches_mask(b, b"####-##-##"))
        || matches_mask(b, b"##:##:##")
        || matches_mask(b, b"####-##-##T##:##:##")
}

fn matches_mask(b: &[u8], mask: &[u8]) -> bool {
    b.len() >= mask.len()
        && mask.iter().enumerate().all(|(i, &m)| {
            b.get(i).is_some_and(|&c| match m {
                b'#' => c.is_ascii_digit(),
                b'?' => c.is_ascii_hexdigit(),
                exact => c == exact,
            })
        })
}
