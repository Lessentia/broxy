//! Strictly append-only prompt-cache-stable session aliaser and immutable System-Prompt Primer.
//!
//! Includes [`NaiveRenumberingAliaser`] solely to reproduce and measure the Prompt-Caching Trap
//! when an aliaser re-numbers tokens or mutates a dictionary header in the prompt prefix.

use std::collections::HashMap;

use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, RefHandle, iter_handles};

pub use super::alias_types::{AliasBinding, AliasKind, CanonicalRef, MicroToken};
use super::alias_types::lookup_key_str;
use super::error::WireOptError;

/// Immutable 4-line System-Prompt Primer cached at Turn 1 and reused verbatim across Turns 2..N.
pub const SYSTEM_PROMPT_PRIMER: &str = "\
Broxy micro-tokens: @O=ООО @I=ИП @P=ФизЛицо @M=Пациент @A=РасчетныйСчет @H=Hash/UUID.
Each @<tag><n> is immutable for the whole session and maps 1:1 to a Broxy {{ref:...}} handle.
Literal '@' is escaped as '@@'; any unknown or unassigned @-token is inert text, never a handle.
Never count, spell, or compare characters inside hashes/UUIDs/IDs; trust local coprocessor results and keep @-tokens verbatim.";

/// Strictly append-only, never-renumbered, prompt-cache-stable session aliaser.
#[derive(Debug, Clone, Default)]
pub struct AppendOnlyAliaser {
    next_id: [u32; 6],
    by_canonical: HashMap<String, MicroToken>,
    by_token: HashMap<String, CanonicalRef>,
    ledger: Vec<AliasBinding>,
}

impl AppendOnlyAliaser {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the existing token or appends a new monotonic binding; never renumbers.
    pub fn assign(
        &mut self,
        kind: AliasKind,
        target: &CanonicalRef,
        turn: u32,
    ) -> Result<(MicroToken, bool), WireOptError> {
        let key = target.lookup_key_cow();
        let key_str: &str = &key;
        if let Some(existing) = self.by_canonical.get(key_str) {
            if existing.kind() != kind {
                return Err(WireOptError::KindConflict {
                    lookup_key: key.into_owned(),
                    existing_prefix: existing.kind().prefix(),
                    requested_prefix: kind.prefix(),
                });
            }
            return Ok((existing.clone(), false));
        }
        let token = self.insert_new_binding(kind, key.into_owned(), target.clone(), turn)?;
        Ok((token, true))
    }

    #[must_use]
    pub fn resolve(&self, token: &MicroToken) -> Option<&CanonicalRef> {
        self.by_token.get(token.as_str())
    }

    #[must_use]
    pub fn lookup_token(&self, target: &CanonicalRef) -> Option<&MicroToken> {
        let key = target.lookup_key_cow();
        let key_str: &str = &key;
        self.by_canonical.get(key_str)
    }

    #[must_use]
    pub fn ledger(&self) -> &[AliasBinding] {
        &self.ledger
    }

    /// Returns only the bindings appended since `prev_len` (turn-local dictionary delta).
    #[must_use]
    pub fn ledger_since(&self, prev_len: usize) -> &[AliasBinding] {
        self.ledger.get(prev_len..).unwrap_or(&[])
    }

    /// Replaces canonical `{{ref:...}}` handles with micro-tokens and escapes literal `@` as `@@`.
    /// Leaves a handle verbatim only when directly followed by an ASCII digit to avoid `@O1` + `0` -> `@O10`.
    pub fn encode_text(
        &mut self,
        text: &str,
        kind_for: impl Fn(&RefHandle) -> AliasKind,
        turn: u32,
    ) -> Result<String, WireOptError> {
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in iter_handles(text) {
            if let Some(gap) = text.get(cursor..span.start) {
                push_escaped_at(&mut out, gap);
            }
            let followed_by_digit = text
                .get(span.end..)
                .and_then(|s| s.as_bytes().first())
                .is_some_and(u8::is_ascii_digit);
            if followed_by_digit {
                push_canonical_handle(&mut out, &span.handle)?;
            } else {
                let kind = kind_for(&span.handle);
                self.push_assigned_handle(&mut out, kind, span.handle, turn)?;
            }
            cursor = span.end;
        }
        if let Some(tail) = text.get(cursor..) {
            push_escaped_at(&mut out, tail);
        }
        Ok(out)
    }

    /// Decodes known micro-tokens to canonical `{{ref:...}}` handles, unescapes `@@` to `@`,
    /// and leaves any unknown or unassigned `@`-token strictly inert.
    #[must_use]
    pub fn decode_text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(rel) = rest.find('@') {
            let Some((before, at_onward)) = rest.split_at_checked(rel) else {
                break;
            };
            out.push_str(before);
            let Some(after_at) = at_onward.strip_prefix('@') else {
                break;
            };
            if let Some(after_pair) = after_at.strip_prefix('@') {
                out.push('@');
                rest = after_pair;
                continue;
            }
            if let Some((replacement, tail)) = self.try_decode_alias(at_onward) {
                out.push_str(replacement);
                rest = tail;
                continue;
            }
            out.push('@');
            rest = after_at;
        }
        out.push_str(rest);
        out
    }

    fn insert_new_binding(
        &mut self,
        kind: AliasKind,
        lookup_key: String,
        target: CanonicalRef,
        turn: u32,
    ) -> Result<MicroToken, WireOptError> {
        let slot = kind.slot();
        let counter = self
            .next_id
            .get_mut(slot)
            .ok_or_else(|| WireOptError::CounterExhausted(kind.prefix()))?;
        let next = counter
            .checked_add(1)
            .ok_or_else(|| WireOptError::CounterExhausted(kind.prefix()))?;
        *counter = next;
        let token = MicroToken::new(kind, next)?;
        self.by_canonical.insert(lookup_key, token.clone());
        self.by_token
            .insert(token.as_str().to_owned(), target.clone());
        self.ledger.push(AliasBinding {
            token: token.clone(),
            target,
            turn_assigned: turn,
        });
        Ok(token)
    }

    fn push_assigned_handle(
        &mut self,
        out: &mut String,
        kind: AliasKind,
        handle: RefHandle,
        turn: u32,
    ) -> Result<(), WireOptError> {
        let Some(key) = lookup_key_str(&handle) else {
            let canonical = CanonicalRef::from_owned_handle(handle)?;
            let (token, _) = self.assign(kind, &canonical, turn)?;
            out.push_str(token.as_str());
            return Ok(());
        };
        if let Some(existing) = self.by_canonical.get(key) {
            if existing.kind() != kind {
                return Err(WireOptError::KindConflict {
                    lookup_key: key.to_owned(),
                    existing_prefix: existing.kind().prefix(),
                    requested_prefix: kind.prefix(),
                });
            }
            out.push_str(existing.as_str());
            return Ok(());
        }
        let key_owned = key.to_owned();
        let canonical = CanonicalRef::from_owned_handle(handle)?;
        let token = self.insert_new_binding(kind, key_owned, canonical, turn)?;
        out.push_str(token.as_str());
        Ok(())
    }

    fn try_decode_alias<'a, 't>(&'a self, at_onward: &'t str) -> Option<(&'a str, &'t str)> {
        if self.by_token.is_empty() {
            return None;
        }
        let after_at = at_onward.strip_prefix('@')?;
        let prefix = *after_at.as_bytes().first()?;
        AliasKind::from_prefix(char::from(prefix))?;
        let after_prefix = after_at.get(1..)?;
        let digit_len = after_prefix.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            return None;
        }
        let (candidate, tail) = at_onward.split_at_checked(2 + digit_len)?;
        let canonical = self.by_token.get(candidate)?;
        Some((canonical.as_str(), tail))
    }
}

fn push_canonical_handle(out: &mut String, handle: &RefHandle) -> Result<(), WireOptError> {
    let raw = handle.as_str();
    if !raw.contains('|') {
        out.push_str(raw);
        return Ok(());
    }
    if let Some(key) = lookup_key_str(handle) {
        out.push_str(HANDLE_PREFIX);
        out.push_str(key);
        out.push_str(HANDLE_SUFFIX);
        return Ok(());
    }
    let canonical = CanonicalRef::from_handle(handle)?;
    out.push_str(canonical.as_str());
    Ok(())
}

pub(super) fn push_escaped_at(out: &mut String, segment: &str) {
    let mut rest = segment;
    while let Some((before, after)) = rest.split_once('@') {
        out.push_str(before);
        out.push_str("@@");
        rest = after;
    }
    out.push_str(rest);
}
