use std::collections::HashMap;

use broxy_proxy::domain::ru_egress::alias_kind_for_ref;
use broxy_proxy::domain::ru_guard::alias_kind_for_ru_entity;
use broxy_proxy::{ProxyError, SessionTokenAliaser};
use broxy_ru_pii::iter_semantic_tokens;
use broxy_vault::iter_handles;
use broxy_wire_opt::AliasKind;

/// Verbatim baseline `40d33fcb1d21` `SessionTokenAliaser` used as differential oracle.
#[derive(Debug)]
pub(super) struct BaselineSessionTokenAliaser {
    next_id: [u32; 6],
    max_entries: usize,
    by_canonical: HashMap<String, String>,
    by_micro: HashMap<String, String>,
}

impl BaselineSessionTokenAliaser {
    pub(super) fn new() -> Self {
        Self::with_capacity(broxy_proxy::MAX_SESSION_ALIASES)
    }

    pub(super) fn with_capacity(max_entries: usize) -> Self {
        Self {
            next_id: [0; 6],
            max_entries: max_entries.max(1),
            by_canonical: HashMap::new(),
            by_micro: HashMap::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.by_micro.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.by_micro.is_empty()
    }

    pub(super) fn clear_and_zeroize(&mut self) {
        self.next_id = [0; 6];
        self.by_canonical.clear();
        self.by_micro.clear();
    }

    fn encode(&mut self, text: &str) -> Result<String, ProxyError> {
        let mut spans: Vec<(usize, usize, AliasKind, String)> = Vec::new();
        for tok in iter_semantic_tokens(text) {
            spans.push((
                tok.start,
                tok.end,
                alias_kind_for_ru_entity(tok.token.kind()),
                tok.token.as_str().to_owned(),
            ));
        }
        for handle in iter_handles(text) {
            let inside = spans
                .iter()
                .any(|(s, e, _, _)| handle.start >= *s && handle.end <= *e);
            if !inside {
                spans.push((
                    handle.start,
                    handle.end,
                    alias_kind_for_ref(&handle.handle),
                    handle.handle.as_str().to_owned(),
                ));
            }
        }
        spans.sort_by_key(|(start, _, _, _)| *start);

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for (start, end, kind, canonical) in spans {
            if start < cursor {
                continue;
            }
            if let Some(gap) = text.get(cursor..start) {
                self.push_gap_preserving_live(&mut out, gap);
            }
            let right_blocked = text
                .get(end..)
                .and_then(|s| s.as_bytes().first())
                .is_some_and(|b| !oracle_is_right_boundary_byte(*b));
            let left_blocked = out
                .as_bytes()
                .last()
                .is_some_and(|b| !oracle_is_left_boundary_byte(*b));
            if left_blocked || right_blocked {
                out.push_str(&canonical);
            } else {
                let micro = self.assign(kind, canonical)?;
                out.push_str(&micro);
            }
            cursor = end;
        }
        if let Some(tail) = text.get(cursor..) {
            self.push_gap_preserving_live(&mut out, tail);
        }
        Ok(out)
    }

    pub(super) fn decode(&self, text: &str) -> String {
        self.decode_inner(text, false)
            .unwrap_or_else(|_| text.to_owned())
    }

    pub(super) fn decode_strict_for_sink(&self, text: &str) -> Result<String, ProxyError> {
        self.decode_inner(text, true)
    }

    fn decode_inner(&self, text: &str, fail_unknown_pii: bool) -> Result<String, ProxyError> {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes.get(i) != Some(&b'@') {
                let len = text
                    .get(i..)
                    .and_then(|s| s.chars().next())
                    .map_or(1, char::len_utf8);
                if let Some(ch) = text.get(i..i + len) {
                    out.push_str(ch);
                }
                i += len;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'@') {
                out.push('@');
                i += 2;
                continue;
            }
            if let Some((consumed, prefix, candidate)) = oracle_parse_bounded_alias_at(text, i) {
                if let Some(canonical) = self.by_micro.get(candidate) {
                    out.push_str(canonical);
                    i += consumed;
                    continue;
                }
                if fail_unknown_pii && prefix != 'H' {
                    return Err(ProxyError::InvalidHttp(
                        "unknown or burned session reference cannot be resolved for sink".into(),
                    ));
                }
            }
            out.push('@');
            i += 1;
        }
        Ok(out)
    }

    fn push_gap_preserving_live(&self, out: &mut String, segment: &str) {
        let bytes = segment.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes.get(i) == Some(&b'@') {
                if let Some((consumed, _, candidate)) = oracle_parse_bounded_alias_at(segment, i)
                    && self.by_micro.contains_key(candidate)
                {
                    out.push_str(candidate);
                    i += consumed;
                    continue;
                }
                out.push_str("@@");
                i += 1;
            } else {
                let len = segment
                    .get(i..)
                    .and_then(|s| s.chars().next())
                    .map_or(1, char::len_utf8);
                if let Some(ch) = segment.get(i..i + len) {
                    out.push_str(ch);
                }
                i += len;
            }
        }
    }

    fn assign(&mut self, kind: AliasKind, canonical: String) -> Result<String, ProxyError> {
        if let Some(existing) = self.by_canonical.get(&canonical) {
            return Ok(existing.clone());
        }
        if self.by_micro.len() >= self.max_entries {
            // Keep byte-for-byte error parity without exposing the configured limit.
            return Err(ProxyError::InvalidHttp(
                "session alias ledger capacity exceeded".into(),
            ));
        }
        let slot = match kind {
            AliasKind::Company => 0,
            AliasKind::Proprietor => 1,
            AliasKind::Person => 2,
            AliasKind::Patient => 3,
            AliasKind::BankAccount => 4,
            AliasKind::Hash => 5,
        };
        let next = self
            .next_id
            .get_mut(slot)
            .and_then(|c| {
                let inc = c.checked_add(1)?;
                *c = inc;
                Some(inc)
            })
            .ok_or_else(|| ProxyError::InvalidHttp("session alias counter exhausted".into()))?;
        let micro = format!("@{}{next}", kind.prefix());
        self.by_canonical.insert(canonical.clone(), micro.clone());
        self.by_micro.insert(micro.clone(), canonical);
        Ok(micro)
    }
}

fn oracle_parse_bounded_alias_at(text: &str, start: usize) -> Option<(usize, char, &str)> {
    let bytes = text.as_bytes();
    if start > 0 && !oracle_is_left_boundary_byte(*bytes.get(start - 1)?) {
        return None;
    }
    let rest = text.get(start + 1..)?;
    let prefix = rest.chars().next()?;
    AliasKind::from_prefix(prefix)?;
    let after = rest.get(prefix.len_utf8()..)?;
    let digits = after.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let total = 1 + prefix.len_utf8() + digits;
    let end = start + total;
    if let Some(&next_b) = bytes.get(end)
        && !oracle_is_right_boundary_byte(next_b)
    {
        return None;
    }
    let candidate = text.get(start..end)?;
    Some((total, prefix, candidate))
}

fn oracle_is_left_boundary_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@' | 0x80..=0xFF))
}

fn oracle_is_right_boundary_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | 0x80..=0xFF))
}

pub(super) fn oracle_result_signature(res: &Result<String, ProxyError>) -> Result<&str, String> {
    match res {
        Ok(s) => Ok(s.as_str()),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn assert_turn_parity(
    actual: &mut SessionTokenAliaser,
    oracle: &mut BaselineSessionTokenAliaser,
    turn: &str,
) {
    let actual_enc = actual.encode(turn);
    let oracle_enc = oracle.encode(turn);
    assert_eq!(
        oracle_result_signature(&actual_enc),
        oracle_result_signature(&oracle_enc),
        "encode mismatch for input: {turn:?}"
    );
    assert_eq!(
        actual.len(),
        oracle.len(),
        "len mismatch for input: {turn:?}"
    );
    assert_eq!(
        actual.is_empty(),
        oracle.is_empty(),
        "is_empty mismatch for input: {turn:?}"
    );

    if let (Ok(a_wire), Ok(o_wire)) = (&actual_enc, &oracle_enc) {
        assert_eq!(
            actual.decode(a_wire),
            oracle.decode(o_wire),
            "decode(encoded) mismatch for input: {turn:?}"
        );
        assert_eq!(
            oracle_result_signature(&actual.decode_strict_for_sink(a_wire)),
            oracle_result_signature(&oracle.decode_strict_for_sink(o_wire)),
            "decode_strict_for_sink(encoded) mismatch for input: {turn:?}"
        );
    }

    assert_eq!(
        actual.decode(turn),
        oracle.decode(turn),
        "decode(raw) mismatch for input: {turn:?}"
    );
    assert_eq!(
        oracle_result_signature(&actual.decode_strict_for_sink(turn)),
        oracle_result_signature(&oracle.decode_strict_for_sink(turn)),
        "decode_strict_for_sink(raw) mismatch for input: {turn:?}"
    );
}
