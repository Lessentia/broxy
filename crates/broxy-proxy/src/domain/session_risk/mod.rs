//! Scope-local linkage of quasi-identifiers. The actor supplies time and entropy.
//! E8 lexical signals use the gate2d rules without optional model context.
//! A duplicate consumes neither capacity nor bits. A full set accepts replays,
//! but the first unrecordable item latches Saturated until expiry or burn.
//! Neither normalized text nor roles are retained.
mod table;
pub(crate) mod turns;

use broxy_ru_pii::domain::session_risk::{CATEGORY_COUNT, ExtractedSignal, extract_turn_signals};
use broxy_vault::Zeroizing;
use ring::hmac;
use serde::Deserialize;

pub use broxy_ru_pii::domain::session_risk::{MAX_TOTAL_BITS, QuasiCategory};
pub use table::SessionRiskTable;

const MAX_ATTRIBUTES: usize = 64;
pub const MAX_TURNS: usize = 1024;
const TURN_INDEX_SLOTS: usize = 2048;
const TURN_INDEX_MASK: usize = TURN_INDEX_SLOTS - 1;
type Fingerprint = [u8; 16];

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "Limits")]
pub struct SessionRiskConfig {
    escalate_bits: u16,
    min_categories: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    escalate_bits: u16,
    min_categories: usize,
}

impl TryFrom<Limits> for SessionRiskConfig {
    type Error = &'static str;
    fn try_from(limits: Limits) -> Result<Self, Self::Error> {
        Self::new(limits.escalate_bits, limits.min_categories)
    }
}

impl SessionRiskConfig {
    pub fn new(escalate_bits: u16, min_categories: usize) -> Result<Self, &'static str> {
        if !(12..=MAX_TOTAL_BITS).contains(&escalate_bits)
            || !(2..=CATEGORY_COUNT).contains(&min_categories)
        {
            return Err("invalid session risk config");
        }
        Ok(Self {
            escalate_bits,
            min_categories,
        })
    }
}

impl Default for SessionRiskConfig {
    fn default() -> Self {
        Self {
            escalate_bits: 18,
            min_categories: 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Normal,
    Escalate,
    Saturated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiskSummary {
    pub verdict: Verdict,
    pub cumulative_bits: u16,
    pub distinct_categories: usize,
    pub unique_turns: usize,
    pub unique_attributes: usize,
}

/// One highest-weight feature per category, keyed separately from turn IDs.
struct QuasiAttributeExtractor {
    salt: Zeroizing<[u8; 32]>,
}

impl QuasiAttributeExtractor {
    fn hmac_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.salt.as_slice())
    }

    fn extract(
        key: &hmac::Key,
        text: &str,
    ) -> impl Iterator<Item = ExtractedSignal<Fingerprint>> + use<> {
        let mut out = [None; CATEGORY_COUNT];
        extract_turn_signals(
            text,
            |category, feature_key| keyed_bucket(key, category, feature_key),
            &mut out,
        );
        out.into_iter().flatten()
    }
}

fn fingerprint(key: &hmac::Key, domain: &[u8], label: &[u8], value: &str) -> Fingerprint {
    let mut ctx = hmac::Context::with_key(key);
    ctx.update(domain);
    ctx.update(&label.len().to_le_bytes());
    ctx.update(label);
    ctx.update(value.as_bytes());
    let tag = ctx.sign();
    let mut prefix = [0; 16];
    for (out, byte) in prefix.iter_mut().zip(tag.as_ref()) {
        *out = *byte;
    }
    prefix
}

fn keyed_bucket(key: &hmac::Key, category: QuasiCategory, feature_key: &str) -> Fingerprint {
    fingerprint(
        key,
        b"attribute",
        &category.index().to_le_bytes(),
        feature_key,
    )
}

enum TurnLookup {
    Seen,
    EmptySlot(usize),
}

enum TurnInsert {
    Duplicate,
    Inserted,
    Full,
}

/// Bounded append-only set of turn digests with an O(1) open-addressing index inside `Zeroizing`.
struct TurnSet {
    hashes: Zeroizing<Vec<Fingerprint>>,
    index: Zeroizing<Vec<u16>>,
}

impl TurnSet {
    fn new() -> Self {
        Self {
            hashes: Zeroizing::new(Vec::with_capacity(MAX_TURNS)),
            index: Zeroizing::new(vec![0u16; TURN_INDEX_SLOTS]),
        }
    }

    fn len(&self) -> usize {
        self.hashes.len()
    }

    fn probe(&self, id: &Fingerprint) -> TurnLookup {
        let [b0, b1, ..] = *id;
        let mut slot = usize::from(u16::from_le_bytes([b0, b1])) & TURN_INDEX_MASK;
        for _ in 0..TURN_INDEX_SLOTS {
            let Some(&entry) = self.index.get(slot) else {
                return TurnLookup::EmptySlot(slot);
            };
            if entry == 0 {
                return TurnLookup::EmptySlot(slot);
            }
            let idx = usize::from(entry.saturating_sub(1));
            if self.hashes.get(idx) == Some(id) {
                return TurnLookup::Seen;
            }
            slot = slot.saturating_add(1) & TURN_INDEX_MASK;
        }
        TurnLookup::EmptySlot(slot)
    }

    fn insert(&mut self, id: Fingerprint) -> TurnInsert {
        let slot = match self.probe(&id) {
            TurnLookup::Seen => return TurnInsert::Duplicate,
            TurnLookup::EmptySlot(slot) => slot,
        };
        if self.hashes.len() >= MAX_TURNS {
            return TurnInsert::Full;
        }
        let Ok(marker) = u16::try_from(self.hashes.len().saturating_add(1)) else {
            return TurnInsert::Full;
        };
        let Some(cell) = self.index.get_mut(slot) else {
            return TurnInsert::Full;
        };
        self.hashes.push(id);
        *cell = marker;
        TurnInsert::Inserted
    }
}

pub struct SessionRiskAccumulator {
    config: SessionRiskConfig,
    extractor: QuasiAttributeExtractor,
    category_bits: Zeroizing<[u16; CATEGORY_COUNT]>,
    attributes: Zeroizing<Vec<Fingerprint>>,
    seen_turns: TurnSet,
    verdict: Verdict,
}

impl SessionRiskAccumulator {
    pub fn new(salt: [u8; 32], config: SessionRiskConfig) -> Result<Self, &'static str> {
        if salt == [0; 32] {
            return Err("zero session salt forbidden");
        }
        Ok(Self {
            config,
            extractor: QuasiAttributeExtractor {
                salt: Zeroizing::new(salt),
            },
            category_bits: Zeroizing::new([0; CATEGORY_COUNT]),
            attributes: Zeroizing::new(Vec::with_capacity(MAX_ATTRIBUTES)),
            seen_turns: TurnSet::new(),
            verdict: Verdict::Normal,
        })
    }

    #[must_use]
    pub fn cumulative_bits(&self) -> u16 {
        self.category_bits.iter().sum()
    }

    #[must_use]
    pub fn summary(&self) -> RiskSummary {
        RiskSummary {
            verdict: self.verdict,
            cumulative_bits: self.cumulative_bits(),
            distinct_categories: self.category_bits.iter().filter(|&&n| n != 0).count(),
            unique_turns: self.seen_turns.len(),
            unique_attributes: self.attributes.len(),
        }
    }

    /// Preserve case for initials. Use identical whitespace for the digest and extractor.
    pub fn observe_turn(&mut self, role: &str, text: &str) -> Verdict {
        if self.verdict != Verdict::Normal {
            return self.verdict;
        }
        let key = self.extractor.hmac_key();
        self.observe_turn_with_key(&key, role, text)
    }

    pub(crate) fn observe_batch(&mut self, turns: &[turns::Turn]) -> Verdict {
        if self.verdict != Verdict::Normal || turns.is_empty() {
            return self.verdict;
        }
        let key = self.extractor.hmac_key();
        for turn in turns {
            let verdict = self.observe_turn_with_key(&key, &turn.role, &turn.text);
            if verdict != Verdict::Normal {
                return verdict;
            }
        }
        self.verdict
    }

    fn observe_turn_with_key(&mut self, key: &hmac::Key, role: &str, text: &str) -> Verdict {
        if self.verdict != Verdict::Normal {
            return self.verdict;
        }
        let normalized = turns::normalize(text);
        if normalized.is_empty() {
            return self.verdict;
        }
        let role = role.trim().to_ascii_lowercase();
        let id = fingerprint(key, b"turn", role.as_bytes(), &normalized);
        match self.seen_turns.insert(id) {
            TurnInsert::Duplicate => return self.verdict,
            TurnInsert::Full => {
                self.verdict = Verdict::Saturated;
                return self.verdict;
            }
            TurnInsert::Inserted => {}
        }
        for signal in QuasiAttributeExtractor::extract(key, &normalized) {
            self.record(signal);
            if self.verdict == Verdict::Saturated {
                return self.verdict;
            }
        }
        if self.cumulative_bits() >= self.config.escalate_bits
            && self.summary().distinct_categories >= self.config.min_categories
        {
            self.verdict = Verdict::Escalate;
        }
        self.verdict
    }

    fn record(&mut self, signal: ExtractedSignal<Fingerprint>) {
        if self.attributes.contains(&signal.bucket_tag) {
            return;
        }
        if self.attributes.len() >= MAX_ATTRIBUTES {
            self.verdict = Verdict::Saturated;
            return;
        }
        self.attributes.push(signal.bucket_tag);
        if let Some(bits) = self.category_bits.get_mut(signal.category.index()) {
            *bits = bits
                .saturating_add(signal.bits)
                .min(signal.category.max_bits());
        }
    }
}
