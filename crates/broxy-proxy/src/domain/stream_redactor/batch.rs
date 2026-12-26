//! Contiguous `Plain`-line batching for [`StreamRedactor`] in `MixedLine` mode.
//!
//! Accumulates consecutive complete physical `Plain` lines (`<= MAX_RECOVERY_LINE_BYTES`) as a
//! zero-copy slice `input[..offset]` and feeds them to `StreamScanner::push_bytes` and
//! `MultilineQuoteState::advance` in one call, while flushing immediately whenever a line could
//! transition `StreamScanner::mode` away from `StreamMode::Normal`.

use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{RefHandle, RefKind, VaultError};

use super::{MAX_RECOVERY_LINE_BYTES, StreamRedactor};
use crate::domain::error::ProxyError;
use crate::domain::mixed_json::{
    JsonFrame, is_non_json_text_line, json_frame, split_line_ending,
};

/// Upper bound on a single physical line that may remain buffered in a `Plain` batch without
/// immediately flushing to refresh `StreamScanner::mode`.
///
/// `StreamScanner` enters `DrainingOversizedToken` only when `pending.len() >= NORMAL_LIMIT`
/// (4096) with an open token starting before `FRAME` (256) and reaching
/// `pending.len() - MAX_HANDLE_BYTES` (96) — requiring at least 3744 bytes. Keeping every
/// un-flushed line below 1024 bytes and flushing after >= 1024 bytes of whitespace/separator
/// bridge lines leaves > 480 bytes of margin (even with `label` 192-byte lookbehind).
pub(super) const SAFE_BATCH_LINE_BYTES: usize = 1024;

/// Cumulative whitespace/separator bridge threshold after which the next non-bridge line flushes.
pub(super) const CARRY_RISK_LIMIT: usize = 1024;

impl StreamRedactor {
    /// Consumes a contiguous prefix of complete `Plain` lines (or a single leading non-`Plain`
    /// line without re-running `json_frame`). Returns `Ok(None)` when `input` has no complete
    /// recovery-sized line at offset 0.
    pub(super) fn push_mixed_plain_batch<C, S, R>(
        &mut self,
        input: &str,
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        hooks: (&mut S, &mut R),
        out: &mut String,
    ) -> Result<Option<usize>, ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&mut C, &str) -> Result<String, ProxyError>,
    {
        let (store, redact_doc) = hooks;
        let (_, policy) = rules;
        let mut offset = 0usize;
        let mut saw_non_json = self.saw_non_json_kept_line;
        let mut carry_risk = self.scanner_carry_risk;
        let mut policy_toggled = !self.secrets_enabled_at_last_scan && policy.secrets.is_enabled();

        while let Some(rem) = input.get(offset..) {
            let Some(rel_nl) = rem.find('\n') else {
                break;
            };
            let line_len = rel_nl + 1;
            if line_len > MAX_RECOVERY_LINE_BYTES {
                break;
            }
            let Some(line) = rem.get(..line_len) else {
                break;
            };
            let (body, _line_ending) = split_line_ending(line);
            if has_json_opener(body) {
                match json_frame(body, false) {
                    Ok(JsonFrame::Text) => {}
                    first_frame => {
                        if offset > 0 {
                            let batch = input.get(..offset).unwrap_or("");
                            self.flush_plain_batch(
                                (batch, saw_non_json, carry_risk),
                                rules,
                                ctx,
                                store,
                                out,
                            )?;
                            return Ok(Some(offset));
                        }
                        self.process_normal_mixed_line_from_frame(
                            (line, true, Some(first_frame)),
                            rules,
                            ctx,
                            (store, redact_doc),
                            out,
                        )?;
                        return Ok(Some(line_len));
                    }
                }
            }

            if !saw_non_json && is_non_json_text_line(body) {
                saw_non_json = true;
            }
            offset += line_len;

            let must_flush =
                line_requires_mode_refresh(line, body, &mut carry_risk, policy_toggled);
            policy_toggled = false;
            if must_flush {
                let batch = input.get(..offset).unwrap_or("");
                self.flush_plain_batch((batch, saw_non_json, carry_risk), rules, ctx, store, out)?;
                return Ok(Some(offset));
            }
        }

        if offset > 0 {
            let batch = input.get(..offset).unwrap_or("");
            self.flush_plain_batch((batch, saw_non_json, carry_risk), rules, ctx, store, out)?;
            return Ok(Some(offset));
        }
        Ok(None)
    }

    fn flush_plain_batch<C, S>(
        &mut self,
        batch_state: (&str, bool, usize),
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        store: &mut S,
        out: &mut String,
    ) -> Result<(), ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
    {
        let (batch, saw_non_json, next_carry_risk) = batch_state;
        self.scan_into(batch, rules, ctx, store, out)?;
        self.quotes.advance(batch);
        self.saw_non_json_kept_line = saw_non_json;
        self.scanner_carry_risk = next_carry_risk;
        Ok(())
    }
}

fn has_json_opener(body: &str) -> bool {
    body.as_bytes().iter().any(|&b| matches!(b, b'{' | b'['))
}

fn is_ws_bridge(body: &str) -> bool {
    let trimmed = body.trim();
    trimmed.is_empty() || trimmed == ":" || trimmed == "="
}

fn line_requires_mode_refresh(
    line: &str,
    body: &str,
    carry_risk: &mut usize,
    policy_toggled: bool,
) -> bool {
    if line.contains("-----BEGIN ") || line.len() >= SAFE_BATCH_LINE_BYTES {
        *carry_risk = CARRY_RISK_LIMIT;
        return true;
    }
    if is_ws_bridge(body) {
        *carry_risk = carry_risk.saturating_add(line.len()).min(CARRY_RISK_LIMIT);
        return policy_toggled;
    }
    let had_high_risk = *carry_risk >= CARRY_RISK_LIMIT;
    *carry_risk = 0;
    had_high_risk || policy_toggled
}
