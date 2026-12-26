//! Bounded RFC 4648 base64 codec, single-pass visual alias restoration, and per-request
//! zeroizing [`VisualReplyContext`] for `broxy.visual.v1`.

use zeroize::Zeroize;

use crate::domain::error::ProxyError;
use crate::domain::session_alias::MAX_SESSION_ALIASES;

use super::VisualAlias;
use super::stream::VisualSseRestorer;
use super::text::{find_alias_at, restore_display_json_bytes, scan_clean_prefix};

pub(super) trait AliasEntry {
    fn pair(&self) -> (&str, &str);
}

impl AliasEntry for VisualAlias {
    fn pair(&self) -> (&str, &str) {
        (self.placeholder.as_str(), self.original.as_str())
    }
}

impl AliasEntry for (&str, &str) {
    fn pair(&self) -> (&str, &str) {
        *self
    }
}

/// Standard RFC 4648 base64 encoder (zero dependencies).
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let [b0, b1, b2] = match chunk {
            [a] => [*a, 0, 0],
            [a, b] => [*a, *b, 0],
            [a, b, c, ..] => [*a, *b, *c],
            [] => continue,
        };
        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let i2 = usize::from(((b1 & 0x0f) << 2) | (b2 >> 6));
        let i3 = usize::from(b2 & 0x3f);
        if let Some(&c) = TABLE.get(i0) {
            out.push(char::from(c));
        }
        if let Some(&c) = TABLE.get(i1) {
            out.push(char::from(c));
        }
        if chunk.len() > 1 {
            if let Some(&c) = TABLE.get(i2) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            if let Some(&c) = TABLE.get(i3) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
    }
    out
}

/// Strict bounded RFC 4648 base64 decoder (ignores ASCII whitespace; rejects invalid chars,
/// malformed padding, and payloads exceeding `max_bytes`).
#[must_use]
pub fn decode_base64_bounded(input: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() / 4).saturating_mul(3).min(max_bytes));
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;
    let mut saw_pad = false;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            if qlen < 2 || pad >= 2 {
                return None;
            }
            saw_pad = true;
            pad += 1;
            qlen += 1;
        } else {
            if saw_pad {
                return None;
            }
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            *quad.get_mut(qlen)? = val;
            qlen += 1;
        }
        if qlen == 4 {
            let emit = 3usize.checked_sub(pad)?;
            if out.len().saturating_add(emit) > max_bytes {
                return None;
            }
            let [a, b0, c, d] = quad;
            out.push((a << 2) | (b0 >> 4));
            if emit >= 2 {
                out.push((b0 << 4) | (c >> 2));
            }
            if emit == 3 {
                out.push((c << 6) | d);
            }
            quad = [0; 4];
            qlen = 0;
            pad = 0;
        }
    }
    if qlen != 0 {
        return None;
    }
    Some(out)
}

/// Restores visual placeholders (`@O1`, `$реквизиты_компании_1`, etc.) in a single longest-match
/// pass without double-expanding restored values or matching `@O1` inside `abc@O1.example`.
#[must_use]
pub fn restore_visual_aliases(text: &str, aliases: &[(&str, &str)]) -> String {
    if aliases.is_empty() || text.is_empty() {
        return text.to_owned();
    }
    let (mask, max_len) = build_mask_and_max(aliases.iter().map(|&(ph, _)| ph));
    if max_len == 0 || scan_clean_prefix(text.as_bytes(), &mask) == text.len() {
        return text.to_owned();
    }
    let mut ordered: Vec<(&str, &str)> = aliases.to_vec();
    ordered.sort_by_key(|(ph, _)| std::cmp::Reverse(ph.len()));
    restore_ordered_with_mask(text, &ordered, &mask)
}

fn build_mask_and_max<'a>(placeholders: impl Iterator<Item = &'a str>) -> ([u64; 4], usize) {
    let mut mask = [0u64; 4];
    let mut max_len = 0usize;
    for ph in placeholders {
        if let Some(&first) = ph.as_bytes().first() {
            if let Some(slot) = mask.get_mut(usize::from(first >> 6)) {
                *slot |= 1u64 << u32::from(first & 63);
            }
            max_len = max_len.max(ph.len());
        }
    }
    (mask, max_len)
}

fn restore_ordered_with_mask<T: AliasEntry>(text: &str, ordered: &[T], mask: &[u64; 4]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    while let Some(rest) = text.get(pos..) {
        if rest.is_empty() {
            break;
        }
        let clean_len = scan_clean_prefix(rest.as_bytes(), mask);
        if clean_len > 0
            && let Some(clean) = rest.get(..clean_len)
        {
            out.push_str(clean);
            pos = pos.saturating_add(clean.len());
            continue;
        }
        let Some(&first) = rest.as_bytes().first() else {
            break;
        };
        if let Some((ph, orig)) = find_alias_at(text, pos, rest, first, true, ordered) {
            out.push_str(orig);
            pos = pos.saturating_add(ph.len());
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            pos = pos.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

/// Strictly request-scoped visual alias table paired to ONE outbound HTTP request and its single
/// paired HTTP/SSE response. Never stored in global/session state; zeroized immediately on drop.
#[derive(Default)]
pub struct VisualReplyContext {
    aliases: Vec<VisualAlias>,
    first_byte_mask: [u64; 4],
    max_placeholder_len: usize,
}

impl std::fmt::Debug for VisualReplyContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisualReplyContext")
            .field("aliases_len", &self.aliases.len())
            .finish()
    }
}

impl Drop for VisualReplyContext {
    fn drop(&mut self) {
        for alias in &mut self.aliases {
            alias.placeholder.zeroize();
            alias.original.zeroize();
            if let Some(kind) = alias.kind.as_mut() {
                kind.zeroize();
            }
        }
        self.aliases.clear();
        self.first_byte_mask.zeroize();
        self.max_placeholder_len.zeroize();
    }
}

impl VisualReplyContext {
    /// Creates a request-scoped reply context from validated aliases.
    #[must_use]
    pub fn from_aliases(aliases: Vec<VisualAlias>) -> Self {
        let mut ctx = Self {
            aliases,
            first_byte_mask: [0; 4],
            max_placeholder_len: 0,
        };
        ctx.reindex();
        ctx
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.aliases.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.aliases.len()
    }

    /// Merges validated visual aliases for a single outbound request, enforcing capacity and
    /// rejecting conflicting mappings for the same placeholder fail-closed.
    pub fn extend_checked(&mut self, incoming: Vec<VisualAlias>) -> Result<(), &'static str> {
        let mut added = false;
        let mut err = None;
        for alias in incoming {
            if let Some(existing) = self
                .aliases
                .iter()
                .find(|a| a.placeholder == alias.placeholder)
            {
                if existing.original != alias.original {
                    err = Some("conflicting visual alias placeholder within request");
                    break;
                }
                continue;
            }
            if self.aliases.len() >= MAX_SESSION_ALIASES {
                err = Some("visual alias request capacity exceeded");
                break;
            }
            self.aliases.push(alias);
            added = true;
        }
        if added {
            self.reindex();
        }
        match err {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    fn reindex(&mut self) {
        self.aliases
            .sort_by_key(|a| std::cmp::Reverse(a.placeholder.len()));
        let (mask, max_len) =
            build_mask_and_max(self.aliases.iter().map(|a| a.placeholder.as_str()));
        self.first_byte_mask = mask;
        self.max_placeholder_len = max_len;
    }

    pub(super) fn aliases(&self) -> &[VisualAlias] {
        &self.aliases
    }

    pub(super) fn first_byte_mask(&self) -> &[u64; 4] {
        &self.first_byte_mask
    }

    pub(super) fn max_placeholder_len(&self) -> usize {
        self.max_placeholder_len
    }

    pub(super) fn might_match(&self, text: &str) -> bool {
        self.max_placeholder_len > 0
            && scan_clean_prefix(text.as_bytes(), &self.first_byte_mask) < text.len()
    }

    /// Restores visual placeholders (`[V<16hex>_<n>]`, etc.) inside one UTF-8 string.
    #[must_use]
    pub fn restore_text(&self, text: &str) -> String {
        if self.aliases.is_empty() || text.is_empty() || !self.might_match(text) {
            return text.to_owned();
        }
        restore_ordered_with_mask(text, &self.aliases, &self.first_byte_mask)
    }

    /// Restores visual placeholders ONLY inside display text fields of a JSON response,
    /// strictly excluding tool-call arguments and preserving proper JSON escaping.
    pub fn restore_json_bytes(&self, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
        restore_display_json_bytes(body, self)
    }

    /// Restores visual placeholders inside plain UTF-8 text response bytes.
    #[must_use]
    pub fn restore_text_bytes(&self, body: &[u8]) -> Vec<u8> {
        if self.aliases.is_empty() || body.is_empty() {
            return body.to_vec();
        }
        match std::str::from_utf8(body) {
            Ok(text) => self.restore_text(text).into_bytes(),
            Err(_) => body.to_vec(),
        }
    }

    /// Restores visual placeholders inside a complete SSE payload (display text fields only,
    /// multi-line `data:` aware, never rewriting tool-call arguments).
    pub fn restore_sse_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, ProxyError> {
        if self.aliases.is_empty() || bytes.is_empty() {
            return Ok(bytes.to_vec());
        }
        let mut restorer = VisualSseRestorer::new(bytes.len().max(256 * 1024));
        let mut out = restorer.push_bytes(bytes, self)?;
        out.extend_from_slice(&restorer.flush(self)?);
        Ok(out)
    }
}
