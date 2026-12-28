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
    token_slices(text, profile).count()
}

/// Tokenizes `text` into deterministic pseudo-tokens whose concatenation equals `text`.
#[must_use]
pub fn tokenize_calibrated(text: &str, profile: TokenizationProfile) -> Vec<String> {
    token_slices(text, profile).map(str::to_owned).collect()
}

fn token_slices(mut text: &str, profile: TokenizationProfile) -> impl Iterator<Item = &str> {
    let mut run = AlnumRun::default();
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let spaces = text.bytes().take_while(|&b| b == b' ').count();
        let step = if spaces == 0 {
            next_token_byte_len(text, profile, &mut run)
        } else if spaces == 1 && text.len() > 1 {
            1 + next_token_byte_len(text.get(1..)?, profile, &mut run)
        } else {
            spaces
        };
        let (token, tail) = text.split_at_checked(step)?;
        text = tail;
        Some(token)
    })
}

fn next_token_byte_len(rest: &str, profile: TokenizationProfile, run: &mut AlnumRun) -> usize {
    let Some(ch) = rest.chars().next() else {
        return 0;
    };
    if (ch == '{' && rest.starts_with("{{")) || (ch == '}' && rest.starts_with("}}")) {
        return 2;
    }
    if ch.is_ascii_alphanumeric() {
        return run.next_len(rest, ch, profile);
    }
    if is_cyrillic(ch) {
        return take_chars_byte_len(rest, is_cyrillic, profile.cyrillic_chunk_chars());
    }
    ch.len_utf8()
}

// An ASCII run can become hexadecimal after a non-hex prefix is consumed.
// Track its trailing hex length once, even when the first token includes a space.
#[derive(Default)]
struct AlnumRun {
    remaining: usize,
    hex_suffix: usize,
}

impl AlnumRun {
    fn scan(text: &str) -> Self {
        let mut run = Self::default();
        for byte in text.bytes().take_while(u8::is_ascii_alphanumeric) {
            run.remaining += 1;
            if byte.is_ascii_hexdigit() {
                run.hex_suffix += 1;
            } else {
                run.hex_suffix = 0;
            }
        }
        run
    }

    fn shatters(&self, rest: &str) -> bool {
        if self.remaining < 8 || self.remaining > self.hex_suffix {
            return false;
        }
        if self.remaining >= 24 {
            return true;
        }
        // Only the final 8..=23 bytes require a mixed letter/digit check.
        let bytes = || rest.bytes().take(self.remaining);
        bytes().any(|b| b.is_ascii_digit()) && bytes().any(|b| b.is_ascii_alphabetic())
    }

    fn next_len(&mut self, rest: &str, ch: char, profile: TokenizationProfile) -> usize {
        if self.remaining == 0 {
            *self = Self::scan(rest);
        }
        let step = if self.shatters(rest) {
            2
        } else if ch.is_ascii_digit() {
            rest.bytes().take(3).take_while(u8::is_ascii_digit).count()
        } else {
            rest.bytes()
                .take(profile.ascii_word_chunk_chars())
                .take_while(u8::is_ascii_alphabetic)
                .count()
        };
        self.remaining -= step;
        step
    }
}

fn is_cyrillic(ch: char) -> bool {
    ('\u{0400}'..='\u{04FF}').contains(&ch)
}

fn take_chars_byte_len(s: &str, pred: impl Fn(char) -> bool, max_chars: usize) -> usize {
    s.chars()
        .take(max_chars)
        .take_while(|c| pred(*c))
        .map(char::len_utf8)
        .sum()
}

/// Computes exact byte- and token-level prefix-cache statistics across cumulative turn prompts.
pub fn compute_prefix_cache_metrics(
    turn_prompts: &[String],
    profile: TokenizationProfile,
) -> Result<PrefixCacheMetrics, WireOptError> {
    if turn_prompts.is_empty() {
        return Err(WireOptError::EmptyTranscript);
    }
    let mut per_turn = Vec::with_capacity(turn_prompts.len());
    let mut prev_text: Option<&str> = None;
    let mut prev_tokens: Vec<&str> = Vec::new();
    let mut total_wire_bytes = 0usize;
    let mut total_tokens = 0usize;
    let mut total_cached_tokens = 0usize;
    let mut total_uncached_tokens = 0usize;
    let mut total_block_aligned_cached_tokens = 0usize;
    let mut total_billable_cost_tenths = 0usize;
    let mut followup_total = 0usize;
    let mut followup_cached = 0usize;

    for (idx, prompt) in turn_prompts.iter().enumerate() {
        let tokens: Vec<_> = token_slices(prompt, profile).collect();
        let (byte_lcp, cached_tokens) = match prev_text {
            Some(prev) => (
                common_byte_prefix_len(prev, prompt),
                common_prefix_len(&prev_tokens, &tokens),
            ),
            None => (0, 0),
        };
        let block_aligned = if cached_tokens >= MIN_CACHE_BLOCK_PREFIX_TOKENS {
            (cached_tokens / CACHE_BLOCK_SIZE_TOKENS) * CACHE_BLOCK_SIZE_TOKENS
        } else {
            0
        };
        let turn_total = tokens.len();
        let uncached = turn_total.saturating_sub(cached_tokens);
        let cost_tenths = uncached.saturating_mul(10).saturating_add(cached_tokens);
        if idx > 0 {
            followup_total = followup_total.saturating_add(turn_total);
            followup_cached = followup_cached.saturating_add(cached_tokens);
        }
        total_wire_bytes = total_wire_bytes.saturating_add(prompt.len());
        total_tokens = total_tokens.saturating_add(turn_total);
        total_cached_tokens = total_cached_tokens.saturating_add(cached_tokens);
        total_uncached_tokens = total_uncached_tokens.saturating_add(uncached);
        total_block_aligned_cached_tokens =
            total_block_aligned_cached_tokens.saturating_add(block_aligned);
        total_billable_cost_tenths = total_billable_cost_tenths.saturating_add(cost_tenths);
        let turn_num = u32::try_from(idx + 1).map_err(|_| WireOptError::CounterExhausted('T'))?;
        per_turn.push(TurnCacheStat {
            turn: turn_num,
            wire_bytes: prompt.len(),
            total_tokens: turn_total,
            byte_lcp,
            cached_tokens,
            uncached_tokens: uncached,
            block_aligned_cached_tokens: block_aligned,
            billable_cost_tenths: cost_tenths,
        });
        prev_text = Some(prompt.as_str());
        prev_tokens = tokens;
    }

    Ok(PrefixCacheMetrics {
        profile,
        total_wire_bytes,
        total_tokens,
        total_cached_tokens,
        total_uncached_tokens,
        total_block_aligned_cached_tokens,
        total_billable_cost_tenths,
        followup_cache_hit_bps: ratio_bps(followup_cached, followup_total),
        overall_cache_hit_bps: ratio_bps(total_cached_tokens, total_tokens),
        per_turn,
    })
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
