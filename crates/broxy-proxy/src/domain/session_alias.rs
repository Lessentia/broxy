//! Bounded, provenance-strict, append-only `SemanticToken` micro-token codec (`@O1`/`@P1`/`@H1`).
//!
//! Security invariants:
//! - Hard capacity bound (`MAX_SESSION_ALIASES`) + checked `u32` monotonic counters (no overflow).
//! - Strict two-sided token boundaries: `abc@P1.example` never decodes `@P1`.
//! - Preserves already-live session micro-tokens on re-encode (contour -> proxy continuity).
//! - Atomic `clear_and_zeroize()` on `burn`; `decode_strict_for_sink` fails closed on unknown/burned
//!   PII aliases.

use std::collections::HashMap;
use std::iter::Peekable;
use std::ops::Range;

use broxy_ru_pii::{SemanticTokenSpan, iter_semantic_tokens};
use broxy_vault::{HandleSpan, iter_handles};
use broxy_wire_opt::AliasKind;
use zeroize::Zeroize;

use crate::domain::error::ProxyError;
use crate::domain::ru_egress::alias_kind_for_ref;
use crate::domain::ru_guard::alias_kind_for_ru_entity;

/// Hard session cap on unique aliases stored in RAM (prevents unbounded growth / DoS).
pub const MAX_SESSION_ALIASES: usize = 4096;

/// Strictly append-only, bounded session alias table.
#[derive(Debug)]
pub struct SessionTokenAliaser {
    next_id: [u32; 6],
    max_entries: usize,
    by_canonical: HashMap<String, String>,
    by_micro: HashMap<String, String>,
}

impl Default for SessionTokenAliaser {
    fn default() -> Self {
        Self::with_capacity(MAX_SESSION_ALIASES)
    }
}

impl SessionTokenAliaser {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            next_id: [0; 6],
            max_entries: max_entries.max(1),
            by_canonical: HashMap::new(),
            by_micro: HashMap::new(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_micro.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_micro.is_empty()
    }

    /// Atomically clears and zeroizes every alias mapping (called on `broxy burn`).
    pub fn clear_and_zeroize(&mut self) {
        self.next_id = [0; 6];
        for (mut k, mut v) in self.by_canonical.drain() {
            k.zeroize();
            v.zeroize();
        }
        for (mut k, mut v) in self.by_micro.drain() {
            k.zeroize();
            v.zeroize();
        }
    }

    /// Compacts semantic tokens and handles into append-only `@O1`/`@I1`/`@P1`/`@M1`/`@A1`/`@H1`.
    /// Already-live micro-tokens from the same session are preserved verbatim without escaping.
    ///
    /// Both [`iter_semantic_tokens`] and [`iter_handles`] advance `cursor = end` on every match,
    /// yielding strictly increasing, non-overlapping spans. Merging the two streams in lockstep
    /// filters handles enclosed by a semantic token in `O(S + H)` time and `O(1)` extra space.
    pub fn encode(&mut self, text: &str) -> Result<String, ProxyError> {
        let mut sem_iter = iter_semantic_tokens(text).peekable();
        let mut handle_iter = iter_handles(text).peekable();
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut active_sem_end = 0usize;

        while let Some((range, kind)) =
            next_merged_span(&mut sem_iter, &mut handle_iter, &mut active_sem_end)
        {
            self.emit_span(text, &mut out, &mut cursor, range, kind)?;
        }

        if let Some(tail) = text.get(cursor..) {
            self.push_gap_preserving_live(&mut out, tail);
        }
        Ok(out)
    }

    /// Restores known `@<tag><n>` micro-tokens strictly at valid token boundaries and unescapes `@@`.
    #[must_use]
    pub fn decode(&self, text: &str) -> String {
        self.decode_inner(text, DecodeMode::PassThrough)
            .unwrap_or_else(|_| text.to_owned())
    }

    /// Strict sink decoding: restores known micro-tokens at valid token boundaries AND rejects
    /// unknown/burned `@[OIPMA]\d+` tokens at token boundaries (fail-closed after `burn`).
    pub fn decode_strict_for_sink(&self, text: &str) -> Result<String, ProxyError> {
        self.decode_inner(text, DecodeMode::FailClosedPii)
    }

    fn emit_span(
        &mut self,
        text: &str,
        out: &mut String,
        cursor: &mut usize,
        range: Range<usize>,
        kind: AliasKind,
    ) -> Result<(), ProxyError> {
        if range.start < *cursor {
            return Ok(());
        }
        let Some(canonical) = text.get(range.clone()) else {
            return Ok(());
        };
        if let Some(gap) = text.get(*cursor..range.start) {
            self.push_gap_preserving_live(out, gap);
        }
        let right_blocked = text
            .get(range.end..)
            .and_then(|s| s.as_bytes().first())
            .is_some_and(|b| !is_right_boundary_byte(*b));
        let left_blocked = out
            .as_bytes()
            .last()
            .is_some_and(|b| !is_left_boundary_byte(*b));
        if left_blocked || right_blocked {
            out.push_str(canonical);
        } else {
            self.assign_into(kind, canonical, out)?;
        }
        *cursor = range.end;
        Ok(())
    }

    fn decode_inner(&self, text: &str, mode: DecodeMode) -> Result<String, ProxyError> {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while let Some(rest) = text.get(i..) {
            let Some((clean, _)) = rest.split_once('@') else {
                out.push_str(rest);
                break;
            };
            out.push_str(clean);
            i += clean.len();
            if bytes.get(i + 1) == Some(&b'@') {
                out.push('@');
                i += 2;
                continue;
            }
            if let Some((consumed, prefix, candidate)) = parse_bounded_alias_at(text, i) {
                if let Some(canonical) = self.by_micro.get(candidate) {
                    out.push_str(canonical);
                    i += consumed;
                    continue;
                }
                if matches!(mode, DecodeMode::FailClosedPii) && prefix != 'H' {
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
        let mut i = 0usize;
        while let Some(rest) = segment.get(i..) {
            let Some((clean, _)) = rest.split_once('@') else {
                out.push_str(rest);
                break;
            };
            out.push_str(clean);
            i += clean.len();
            if let Some((consumed, _, candidate)) = parse_bounded_alias_at(segment, i)
                && self.by_micro.contains_key(candidate)
            {
                out.push_str(candidate);
                i += consumed;
                continue;
            }
            out.push_str("@@");
            i += 1;
        }
    }

    fn assign_into(
        &mut self,
        kind: AliasKind,
        canonical: &str,
        out: &mut String,
    ) -> Result<(), ProxyError> {
        if let Some(existing) = self.by_canonical.get(canonical) {
            out.push_str(existing);
            return Ok(());
        }
        if self.by_micro.len() >= self.max_entries {
            return Err(ProxyError::InvalidHttp(format!(
                "session alias ledger capacity exceeded (limit={})",
                self.max_entries
            )));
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
        out.push_str(&micro);
        self.by_canonical
            .insert(canonical.to_owned(), micro.clone());
        self.by_micro.insert(micro, canonical.to_owned());
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum DecodeMode {
    PassThrough,
    FailClosedPii,
}

fn next_merged_span<S, H>(
    sem_iter: &mut Peekable<S>,
    handle_iter: &mut Peekable<H>,
    active_sem_end: &mut usize,
) -> Option<(Range<usize>, AliasKind)>
where
    S: Iterator<Item = SemanticTokenSpan>,
    H: Iterator<Item = HandleSpan>,
{
    loop {
        let sem_first = match (sem_iter.peek(), handle_iter.peek()) {
            (Some(s), Some(h)) => s.start <= h.start,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => return None,
        };
        if sem_first {
            let tok = sem_iter.next()?;
            *active_sem_end = (*active_sem_end).max(tok.end);
            return Some((
                tok.start..tok.end,
                alias_kind_for_ru_entity(tok.token.kind()),
            ));
        }
        let handle = handle_iter.next()?;
        if handle.end > *active_sem_end {
            return Some((handle.start..handle.end, alias_kind_for_ref(&handle.handle)));
        }
    }
}

/// Parses `@<Prefix><Digits>` ONLY when bounded on BOTH sides so `abc@P1.example` is never matched.
pub(crate) fn parse_bounded_alias_at(text: &str, start: usize) -> Option<(usize, char, &str)> {
    let bytes = text.as_bytes();
    if start > 0 && !is_left_boundary_byte(*bytes.get(start - 1)?) {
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
        && !is_right_boundary_byte(next_b)
    {
        return None;
    }
    let candidate = text.get(start..end)?;
    Some((total, prefix, candidate))
}

pub(crate) fn is_left_boundary_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@' | 0x80..=0xFF))
}

pub(crate) fn is_right_boundary_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | 0x80..=0xFF))
}

#[cfg(test)]
mod tests {
    use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX};

    use super::{SessionTokenAliaser, parse_bounded_alias_at};
    use crate::domain::error::ProxyError;

    #[test]
    fn unit_linear_merge_and_bulk_decode_boundaries() -> Result<(), ProxyError> {
        let mut aliaser = SessionTokenAliaser::new();
        let src = format!(
            "Акт [ООО:{HANDLE_PREFIX}org_11111111{HANDLE_SUFFIX}] и {HANDLE_PREFIX}sha_22222222{HANDLE_SUFFIX} 🚀 user@O1.ru @@O1"
        );
        let wire = aliaser.encode(&src)?;
        assert_eq!(wire, "Акт @O1 и @H1 🚀 user@@O1.ru @@@@O1");
        assert_eq!(aliaser.len(), 2);
        assert_eq!(aliaser.decode(&wire), src);
        assert_eq!(aliaser.decode_strict_for_sink(&wire)?, src);
        assert_eq!(aliaser.encode("живой @O1 и @X9")?, "живой @O1 и @@X9");
        assert_eq!(parse_bounded_alias_at(" @O1 ", 1), Some((3, 'O', "@O1")));
        assert_eq!(parse_bounded_alias_at("a@O1", 1), None);
        assert_eq!(parse_bounded_alias_at("@@O1", 1), None);
        assert_eq!(parse_bounded_alias_at("@О1", 0), None);
        Ok(())
    }
}
