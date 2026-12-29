use super::fold::{CHUNK_BYTES, FoldScratch};
use super::nearby::{DIRECT_PREFIXES, WINDOW_BYTES};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, BuildError};
use std::sync::LazyLock;

const PREFILTER_MIN_BYTES: usize = 8192;
// A raw context label is at most 96 bytes. A nearby trigger is a single
// word, shorter still. Even at a UTF-8 split, one chunk contains it whole.
const CHUNK_OVERLAP: usize = 112;

#[derive(Clone, Copy)]
enum Trigger {
    Immediate,
    CardA,
    CardB,
}

use Trigger::{CardA, CardB, Immediate};

// Search substrings only. The scanner can split on punctuation discarded
// during folding, or clip a neighbor at the start of either prefix window.
// "код" also covers "кода" and "кодом", including the latter's card use.
const TRIGGERS: &[(&str, Trigger)] = &[
    ("cvv", Immediate),
    ("cvc", Immediate),
    ("cardsecuritycode", Immediate),
    ("token", Immediate),
    ("bearer", Immediate),
    ("secret", Immediate),
    ("токен", Immediate),
    ("секрет", Immediate),
    ("авторизаци", Immediate),
    ("подтверждения", Immediate),
    ("активации", Immediate),
    ("верификации", Immediate),
    ("интеграции", Immediate),
    ("доступа", Immediate),
    ("сессии", Immediate),
    ("код", Immediate),
    ("key", Immediate),
    ("api", Immediate),
    ("ключ", Immediate),
    ("auth", Immediate),
    ("pin", Immediate),
    ("пин", Immediate),
    ("карт", CardA),
    ("оплаты", CardA),
    ("платежа", CardA),
    ("проверки", CardB),
    ("безопасности", CardB),
    ("обороте", CardB),
    ("обратной", CardB),
    ("защитный", CardB),
    ("стороны", CardB),
    ("проверочный", CardB),
];

static DIRECT_PREFIX_AC: LazyLock<Result<AhoCorasick, BuildError>> = LazyLock::new(|| {
    AhoCorasickBuilder::new()
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .build(DIRECT_PREFIXES)
});

static COMPACT_AC: LazyLock<Result<AhoCorasick, BuildError>> = LazyLock::new(|| {
    AhoCorasickBuilder::new()
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .build(TRIGGERS.iter().map(|(pat, _)| *pat))
});

#[derive(Default)]
struct CardState {
    last_a: Option<usize>,
    last_b: Option<usize>,
}

impl CardState {
    fn record(&mut self, trigger: Trigger, pos: usize) -> bool {
        let (same, other) = match trigger {
            Immediate => return true,
            CardA => (&mut self.last_a, self.last_b),
            CardB => (&mut self.last_b, self.last_a),
        };
        // Keep the furthest offset even if the overlap replays earlier hits.
        // A later opposite hit can only reduce this one-sided distance.
        *same = Some(same.map_or(pos, |prev| prev.max(pos)));
        other.is_some_and(|prev| pos.saturating_sub(prev) <= WINDOW_BYTES)
    }
}

/// A negative answer rules out direct prefixes, context labels and nearby
/// words. Any failure to build or inspect the folded view requires a scan.
pub(super) fn may_contain_secret(text: &str) -> bool {
    if text.len() < PREFILTER_MIN_BYTES {
        return true;
    }
    let Ok(direct) = &*DIRECT_PREFIX_AC else {
        return true;
    };
    if direct.is_match(text) {
        return true;
    }
    let Ok(ac) = &*COMPACT_AC else {
        return true;
    };
    let mut scratch = FoldScratch::new();
    let mut cards = CardState::default();
    let mut start = 0usize;
    loop {
        let end = text.floor_char_boundary(start.saturating_add(CHUNK_BYTES).min(text.len()));
        let Some(chunk) = text.get(start..end) else {
            return true;
        };
        let Some((compact, positions)) = scratch.fold_chunk(chunk) else {
            return true;
        };
        for mat in ac.find_overlapping_iter(compact) {
            let Some(&(_, trigger)) = TRIGGERS.get(mat.pattern().as_usize()) else {
                return true;
            };
            let Some(&offset) = positions.get(mat.start()) else {
                return true;
            };
            if cards.record(trigger, start + usize::from(offset)) {
                return true;
            }
        }
        if end == text.len() {
            return false;
        }
        start = text.floor_char_boundary(end.saturating_sub(CHUNK_OVERLAP));
    }
}
