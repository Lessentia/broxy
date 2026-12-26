//! Calibrated BPE token estimator and exact prefix-cache metrics.
//!
//! NOTE: Neither `tiktoken` nor `tokenizers` is available in this offline environment.
//! [`tokenize_calibrated`] uses deterministic pre-tokenization rules modeled on OpenAI
//! `o200k_base` / `cl100k_base` (letter/digit splitting, 3-digit numeric chunks, 2-char hex
//! shattering, and conservative Cyrillic chunking) and preserves exact byte concatenation.

use serde::{Deserialize, Serialize};

use super::error::WireOptError;

/// Minimum prompt prefix before block-aligned caching activates (OpenAI-style 1024 tokens).
pub const MIN_CACHE_BLOCK_PREFIX_TOKENS: usize = 1024;
/// Fixed block granularity for block-aligned prompt caching (OpenAI-style 128 tokens).
pub const CACHE_BLOCK_SIZE_TOKENS: usize = 128;

/// Calibrated tokenizer profile used when native BPE libraries are unavailable offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenizationProfile {
    /// Modeled on `o200k_base`: Cyrillic ~3 chars/token, ASCII ~6-8 chars/token, digits 3/token, hex 2/token.
    O200kCalibrated,
    /// Conservative `cl100k_base` cross-check: Cyrillic ~2 chars/token, ASCII ~5 chars/token, digits 3/token, hex 2/token.
    Cl100kCalibrated,
}

impl TokenizationProfile {
    /// Human-readable identifier used in reports and JSON exports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::O200kCalibrated => "o200k_calibrated_offline",
            Self::Cl100kCalibrated => "cl100k_calibrated_offline",
        }
    }

    const fn cyrillic_chunk_chars(self) -> usize {
        match self {
            Self::O200kCalibrated => 3,
            Self::Cl100kCalibrated => 2,
        }
    }

    const fn ascii_word_chunk_chars(self) -> usize {
        match self {
            Self::O200kCalibrated => 8,
            Self::Cl100kCalibrated => 5,
        }
    }
}

/// Prefix-cache statistics for a single API turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCacheStat {
    pub turn: u32,
    pub wire_bytes: usize,
    pub total_tokens: usize,
    pub byte_lcp: usize,
    pub cached_tokens: usize,
    pub uncached_tokens: usize,
    pub block_aligned_cached_tokens: usize,
    /// Exact integer cost index scaled by 10: `uncached * 10 + cached * 1` (90% cache discount).
    pub billable_cost_tenths: usize,
}

/// Cumulative prefix-cache metrics across a multi-turn transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixCacheMetrics {
    pub profile: TokenizationProfile,
    pub total_wire_bytes: usize,
    pub total_tokens: usize,
    pub total_cached_tokens: usize,
    pub total_uncached_tokens: usize,
    pub total_block_aligned_cached_tokens: usize,
    pub total_billable_cost_tenths: usize,
    /// Exact token-prefix cache hit rate across turns 2..=N, scaled by 100 (basis points).
    pub followup_cache_hit_bps: u32,
    /// Exact token-prefix cache hit rate across all turns 1..=N, scaled by 100 (basis points).
    pub overall_cache_hit_bps: u32,
    pub per_turn: Vec<TurnCacheStat>,
}

/// Side-by-side comparison proving naive re-numbering breaks prompt caching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheComparison {
    pub naive_renumbering: PrefixCacheMetrics,
    pub append_only: PrefixCacheMetrics,
}

/// Byte length of the longest common prefix of two UTF-8 strings.
#[must_use]
pub fn common_byte_prefix_len(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

/// Token count of the longest common prefix of two token sequences.
#[must_use]
pub fn common_token_prefix_len(a: &[String], b: &[String]) -> usize {
    common_prefix_len(a, b)
}

fn common_prefix_len<T: PartialEq>(a: &[T], b: &[T]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

/// Returns the calibrated token count for `text` under `profile`.
#[must_use]
pub fn estimate_tokens(text: &str, profile: TokenizationProfile) -> usize {
    let mut count = 0usize;
    for_each_token(text, profile, |_| count += 1);
    count
}

/// Tokenizes `text` into deterministic pseudo-tokens whose concatenation equals `text`.
#[must_use]
pub fn tokenize_calibrated(text: &str, profile: TokenizationProfile) -> Vec<String> {
    let mut tokens = Vec::new();
    for_each_token(text, profile, |tok| tokens.push(tok.to_string()));
    tokens
}

fn for_each_token<'a>(text: &'a str, profile: TokenizationProfile, mut emit: impl FnMut(&'a str)) {
    let mut idx = 0usize;
    while let Some(rest) = text.get(idx..).filter(|s| !s.is_empty()) {
        let Some(ch) = rest.chars().next() else { return };
        if ch == ' ' {
            idx = emit_space_step(text, idx, rest, profile, &mut emit);
        } else if ch.is_ascii_alphanumeric() {
            idx = emit_alnum_run(text, idx, idx, profile, &mut emit);
        } else {
            let step = non_alnum_token_len(rest, ch, profile);
            if let Some(tok) = text.get(idx..idx + step) {
                emit(tok);
            }
            idx += step;
        }
    }
}

fn emit_space_step<'a>(
    text: &'a str,
    idx: usize,
    rest: &'a str,
    profile: TokenizationProfile,
    emit: &mut impl FnMut(&'a str),
) -> usize {
    let space_run = rest.bytes().take_while(|&b| b == b' ').count();
    if space_run == 1
        && let Some(after) = text.get(idx + 1..)
        && let Some(next_ch) = after.chars().next()
    {
        if next_ch.is_ascii_alphanumeric() {
            return emit_alnum_run(text, idx, idx + 1, profile, emit);
        }
        let end = idx + 1 + non_alnum_token_len(after, next_ch, profile);
        if let Some(tok) = text.get(idx..end) {
            emit(tok);
            return end;
        }
    }
    if let Some(tok) = text.get(idx..idx + space_run) {
        emit(tok);
    }
    idx + space_run
}

struct AlnumRunSummary {
    len: usize,
    last_non_hex: Option<usize>,
    last_digit: Option<usize>,
    last_hex_letter: Option<usize>,
}

impl AlnumRunSummary {
    fn scan(bytes: &[u8]) -> Self {
        let (mut len, mut last_non_hex, mut last_digit, mut last_hex_letter) =
            (0usize, None, None, None);
        for (pos, &byte) in bytes.iter().enumerate() {
            if !byte.is_ascii_alphanumeric() {
                break;
            }
            len = pos + 1;
            if byte.is_ascii_digit() {
                last_digit = Some(pos);
            } else if matches!(byte, b'a'..=b'f' | b'A'..=b'F') {
                last_hex_letter = Some(pos);
            } else {
                last_non_hex = Some(pos);
            }
        }
        Self { len, last_non_hex, last_digit, last_hex_letter }
    }

    fn is_hex_shatter_at(&self, offset: usize) -> bool {
        let rem = self.len.saturating_sub(offset);
        let all_hex = self.last_non_hex.is_none_or(|pos| pos < offset);
        let has_digit = self.last_digit.is_some_and(|pos| pos >= offset);
        let has_hex_letter = self.last_hex_letter.is_some_and(|pos| pos >= offset);
        rem >= 8 && all_hex && ((has_digit && has_hex_letter) || rem >= 24)
    }
}

fn emit_alnum_run<'a>(
    text: &'a str,
    lead_start: usize,
    run_start: usize,
    profile: TokenizationProfile,
    emit: &mut impl FnMut(&'a str),
) -> usize {
    let Some(bytes) = text.get(run_start..).map(str::as_bytes) else { return run_start };
    let summary = AlnumRunSummary::scan(bytes);
    let Some(run_bytes) = bytes.get(..summary.len) else { return run_start };
    let word_chunk = profile.ascii_word_chunk_chars();
    let mut offset = 0usize;
    while let Some(rest_bytes) = run_bytes.get(offset..).filter(|s| !s.is_empty()) {
        let step = alnum_step(rest_bytes, &summary, offset, word_chunk);
        let tok_start = if offset == 0 { lead_start } else { run_start + offset };
        let next_offset = offset + step;
        if let Some(tok) = text.get(tok_start..run_start + next_offset) {
            emit(tok);
        }
        offset = next_offset;
    }
    run_start + summary.len
}

fn alnum_step(rest: &[u8], summary: &AlnumRunSummary, offset: usize, word_chunk: usize) -> usize {
    if summary.is_hex_shatter_at(offset) {
        return rest.len().min(2);
    }
    match rest.first() {
        Some(b) if b.is_ascii_digit() => {
            rest.iter().take(3).take_while(|b| b.is_ascii_digit()).count()
        }
        Some(_) => rest.iter().take(word_chunk).take_while(|b| b.is_ascii_alphabetic()).count(),
        None => 0,
    }
}

fn non_alnum_token_len(rest: &str, ch: char, profile: TokenizationProfile) -> usize {
    if (ch == '{' && rest.starts_with("{{")) || (ch == '}' && rest.starts_with("}}")) {
        return 2;
    }
    if is_cyrillic(ch) {
        return rest
            .chars()
            .take(profile.cyrillic_chunk_chars())
            .take_while(|c| is_cyrillic(*c))
            .map(char::len_utf8)
            .sum();
    }
    ch.len_utf8()
}

fn is_cyrillic(ch: char) -> bool {
    ('\u{0400}'..='\u{04FF}').contains(&ch)
}

/// Computes exact byte- and token-level prefix-cache statistics across cumulative turn prompts.
pub fn compute_prefix_cache_metrics(
    turn_prompts: &[String],
    profile: TokenizationProfile,
) -> Result<PrefixCacheMetrics, WireOptError> {
    if turn_prompts.is_empty() {
        return Err(WireOptError::EmptyTranscript);
    }
    let mut prev_text: Option<&str> = None;
    let mut prev_tokens: Vec<&str> = Vec::new();
    let mut curr_tokens: Vec<&str> = Vec::new();
    let mut followup_total = 0usize;
    let mut followup_cached = 0usize;
    let mut out = PrefixCacheMetrics {
        profile,
        total_wire_bytes: 0,
        total_tokens: 0,
        total_cached_tokens: 0,
        total_uncached_tokens: 0,
        total_block_aligned_cached_tokens: 0,
        total_billable_cost_tenths: 0,
        followup_cache_hit_bps: 0,
        overall_cache_hit_bps: 0,
        per_turn: Vec::with_capacity(turn_prompts.len()),
    };

    for (idx, prompt) in turn_prompts.iter().enumerate() {
        curr_tokens.clear();
        for_each_token(prompt.as_str(), profile, |tok| curr_tokens.push(tok));
        let (byte_lcp, cached) = match prev_text {
            Some(prev) => (
                common_byte_prefix_len(prev, prompt),
                common_prefix_len(&prev_tokens, &curr_tokens),
            ),
            None => (0, 0),
        };
        let block_aligned = if cached >= MIN_CACHE_BLOCK_PREFIX_TOKENS {
            (cached / CACHE_BLOCK_SIZE_TOKENS) * CACHE_BLOCK_SIZE_TOKENS
        } else {
            0
        };
        let total = curr_tokens.len();
        let uncached = total.saturating_sub(cached);
        let cost = uncached.saturating_mul(10).saturating_add(cached);
        if idx > 0 {
            followup_total = followup_total.saturating_add(total);
            followup_cached = followup_cached.saturating_add(cached);
        }
        out.total_wire_bytes = out.total_wire_bytes.saturating_add(prompt.len());
        out.total_tokens = out.total_tokens.saturating_add(total);
        out.total_cached_tokens = out.total_cached_tokens.saturating_add(cached);
        out.total_uncached_tokens = out.total_uncached_tokens.saturating_add(uncached);
        out.total_block_aligned_cached_tokens =
            out.total_block_aligned_cached_tokens.saturating_add(block_aligned);
        out.total_billable_cost_tenths = out.total_billable_cost_tenths.saturating_add(cost);
        let turn = u32::try_from(idx + 1).map_err(|_| WireOptError::CounterExhausted('T'))?;
        out.per_turn.push(TurnCacheStat {
            turn,
            wire_bytes: prompt.len(),
            total_tokens: total,
            byte_lcp,
            cached_tokens: cached,
            uncached_tokens: uncached,
            block_aligned_cached_tokens: block_aligned,
            billable_cost_tenths: cost,
        });
        prev_text = Some(prompt.as_str());
        std::mem::swap(&mut prev_tokens, &mut curr_tokens);
    }

    out.followup_cache_hit_bps = ratio_bps(followup_cached, followup_total);
    out.overall_cache_hit_bps = ratio_bps(out.total_cached_tokens, out.total_tokens);
    Ok(out)
}

fn ratio_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let num = u128::try_from(numerator).unwrap_or(0);
    let den = u128::try_from(denominator).unwrap_or(1);
    let scaled = num.saturating_mul(10_000) / den;
    u32::try_from(scaled).unwrap_or(10_000)
}
