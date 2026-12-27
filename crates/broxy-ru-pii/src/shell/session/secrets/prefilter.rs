use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, BuildError, Match};
use std::sync::LazyLock;
use zeroize::Zeroize;

const PREFILTER_MIN_BYTES: usize = 8192;
const CHUNK_BYTES: usize = 2048;
const CHUNK_OVERLAP: usize = 112;
const CARD_PAIR_MAX_DIST: usize = 160;

#[derive(Clone, Copy)]
enum Trigger {
    Immediate,
    CardA,
    CardB,
    KodWord,
    KodAndCardB,
    Key,
    Api,
    Klyuch,
    Auth,
    PinLatin,
    PinCyrillic,
}

enum FoldOutcome { Ready, SpecialUnicode }

use Trigger::{
    Api, Auth, CardA, CardB, Immediate, Key, Klyuch, KodAndCardB, KodWord, PinCyrillic, PinLatin,
};

const TRIGGERS: &[(&str, Trigger)] = &[
    ("cvv", Immediate), ("cvc", Immediate), ("cardsecuritycode", Immediate), ("token", Immediate),
    ("bearer", Immediate), ("secret", Immediate), ("authorization", Immediate), ("токен", Immediate),
    ("секрет", Immediate), ("авторизаци", Immediate), ("подтверждения", Immediate),
    ("активации", Immediate), ("верификации", Immediate), ("интеграции", Immediate),
    ("доступа", Immediate), ("сессии", Immediate), ("карт", CardA), ("оплаты", CardA),
    ("платежа", CardA), ("проверки", CardB), ("безопасности", CardB), ("обороте", CardB),
    ("обратной", CardB), ("защитный", CardB), ("стороны", CardB), ("проверочный", CardB),
    ("кодом", KodAndCardB), ("код", KodWord), ("кода", KodWord), ("key", Key), ("api", Api),
    ("ключ", Klyuch), ("auth", Auth), ("pin", PinLatin), ("пин", PinCyrillic),
];

static DIRECT_PREFIX_AC: LazyLock<Result<AhoCorasick, BuildError>> = LazyLock::new(|| {
    AhoCorasickBuilder::new()
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .build(["sk-", "ghp_", "github_pat_", "xoxb-", "xoxp-", "glpat-"])
});

static COMPACT_AC: LazyLock<Result<AhoCorasick, BuildError>> = LazyLock::new(|| {
    AhoCorasickBuilder::new()
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .build(TRIGGERS.iter().map(|(pat, _)| *pat))
});

struct FoldScratch {
    compact: [u8; CHUNK_BYTES],
    orig_pos: [u16; CHUNK_BYTES],
    len: usize,
}

impl FoldScratch {
    const fn new() -> Self {
        Self { compact: [0_u8; CHUNK_BYTES], orig_pos: [0_u16; CHUNK_BYTES], len: 0 }
    }

    fn push_byte(&mut self, byte: u8, rel: u16) {
        if let (Some(dst), Some(pos)) = (
            self.compact.get_mut(self.len),
            self.orig_pos.get_mut(self.len),
        ) {
            *dst = byte;
            *pos = rel;
            self.len += 1;
        }
    }
}

impl Drop for FoldScratch {
    fn drop(&mut self) {
        self.compact.zeroize();
        self.orig_pos.zeroize();
    }
}

#[derive(Default)]
struct CardState {
    last_a: Option<usize>,
    last_b: Option<usize>,
}

impl CardState {
    fn record_a(&mut self, pos: usize) -> bool {
        let hit = self.last_b.is_some_and(|b| pos.abs_diff(b) <= CARD_PAIR_MAX_DIST);
        self.last_a = Some(self.last_a.map_or(pos, |prev| prev.max(pos)));
        hit
    }

    fn record_b(&mut self, pos: usize) -> bool {
        let hit = self.last_a.is_some_and(|a| pos.abs_diff(a) <= CARD_PAIR_MAX_DIST);
        self.last_b = Some(self.last_b.map_or(pos, |prev| prev.max(pos)));
        hit
    }
}

/// Zero-init, zero-alloc exact byte check equivalent to `text.chars().any(is_invisible)`.
pub(super) fn contains_invisible(text: &str) -> bool {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if !matches!(b, 0xC2 | 0xE2 | 0xEF) {
            continue;
        }
        let pair = (bytes.get(i + 1).copied(), bytes.get(i + 2).copied());
        if (b == 0xC2 && pair.0 == Some(0xAD))
            || (b == 0xE2
                && matches!(pair, (Some(0x80), Some(0x8B..=0x8D)) | (Some(0x81), Some(0xA0))))
            || (b == 0xEF && pair == (Some(0xBB), Some(0xBF)))
        {
            return true;
        }
    }
    false
}

/// Lossless prefilter: returns `false` only when `scan(text)` is guaranteed to return empty.
/// Short inputs skip `LazyLock` initialization and go straight to the zero-alloc scanner.
pub(super) fn may_contain_secret(text: &str) -> bool {
    if text.len() < PREFILTER_MIN_BYTES {
        return true;
    }
    match &*DIRECT_PREFIX_AC {
        Ok(ac) if ac.is_match(text) => return true,
        Ok(_) => {}
        Err(_) => return true,
    }
    let Ok(ac) = &*COMPACT_AC else {
        return true;
    };
    let mut scratch = FoldScratch::new();
    let mut card_state = CardState::default();
    let mut chunk_start = 0;
    while chunk_start < text.len() {
        let raw_end = chunk_start.saturating_add(CHUNK_BYTES).min(text.len());
        let chunk_end = text.floor_char_boundary(raw_end);
        let Some(chunk) = text.get(chunk_start..chunk_end) else {
            return true;
        };
        if matches!(fold_chunk(&mut scratch, chunk), FoldOutcome::SpecialUnicode)
            || check_compact_matches(text, chunk_start, &scratch, ac, &mut card_state)
        {
            return true;
        }
        if chunk_end >= text.len() {
            break;
        }
        let next_start = text.floor_char_boundary(chunk_end.saturating_sub(CHUNK_OVERLAP));
        chunk_start = if next_start > chunk_start { next_start } else { chunk_end };
    }
    false
}

fn fold_chunk(scratch: &mut FoldScratch, chunk: &str) -> FoldOutcome {
    scratch.len = 0;
    let bytes = chunk.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let Ok(rel) = u16::try_from(i) else {
            return FoldOutcome::SpecialUnicode;
        };
        if b < 0x80 {
            if !matches!(b, b'_' | b'-' | b' ' | b'.' | b'/' | b'\\') {
                scratch.push_byte(b.to_ascii_lowercase(), rel);
            }
            i += 1;
        } else if b == 0xD0 || b == 0xD1 {
            let Some(&b1) = bytes.get(i + 1) else {
                return FoldOutcome::SpecialUnicode;
            };
            let (f0, f1) = fold_cyrillic_pair(b, b1);
            scratch.push_byte(f0, rel);
            scratch.push_byte(f1, rel);
            i += 2;
        } else if (b == 0xC4 && bytes.get(i + 1) == Some(&0xB0))
            || (b == 0xE2 && bytes.get(i + 1) == Some(&0x84) && bytes.get(i + 2) == Some(&0xAA))
        {
            return FoldOutcome::SpecialUnicode;
        } else {
            let width = if b < 0xE0 { 2 } else if b < 0xF0 { 3 } else { 4 };
            for off in 0..width {
                let Some(&raw_byte) = bytes.get(i + off) else {
                    return FoldOutcome::SpecialUnicode;
                };
                scratch.push_byte(raw_byte, rel);
            }
            i += width;
        }
    }
    FoldOutcome::Ready
}

fn check_compact_matches(
    text: &str,
    chunk_start: usize,
    scratch: &FoldScratch,
    ac: &AhoCorasick,
    card_state: &mut CardState,
) -> bool {
    let Some(haystack) = scratch.compact.get(..scratch.len) else {
        return true;
    };
    ac.find_overlapping_iter(haystack)
        .any(|mat| trigger_fires(text, chunk_start, scratch, mat, card_state))
}

fn trigger_fires(
    text: &str,
    chunk_start: usize,
    scratch: &FoldScratch,
    mat: Match,
    card_state: &mut CardState,
) -> bool {
    let Some(&(_, trigger)) = TRIGGERS.get(mat.pattern().as_usize()) else {
        return true;
    };
    let (Some(&rel_start), Some(&rel_last)) = (
        scratch.orig_pos.get(mat.start()),
        scratch.orig_pos.get(mat.end().saturating_sub(1)),
    ) else {
        return true;
    };
    let abs_start = chunk_start + usize::from(rel_start);
    let last_char_start = chunk_start + usize::from(rel_last);
    let Some(last_ch) = text.get(last_char_start..).and_then(|s| s.chars().next()) else {
        return true;
    };
    let abs_end = last_char_start + last_ch.len_utf8();
    match trigger {
        Immediate => true,
        CardA => card_state.record_a(abs_start),
        CardB => card_state.record_b(abs_start),
        KodAndCardB => {
            card_state.record_b(abs_start)
                || is_whole_kod_with_long_candidate(text, abs_start, abs_end, mat.len())
        }
        KodWord => is_whole_kod_with_long_candidate(text, abs_start, abs_end, mat.len()),
        Key | Auth => prev_ok(text, abs_start, |_| false) && next_ok(text, abs_end, |_| false),
        Api => {
            prev_ok(text, abs_start, |c| matches!(c, 'x' | 'X' | 'ч' | 'Ч'))
                && next_ok(text, abs_end, |c| matches!(c, 'k' | 'K' | 'к' | 'К'))
        }
        Klyuch => {
            prev_ok(text, abs_start, |_| false)
                && next_ok(text, abs_end, |c| matches!(c, 'а' | 'А' | 'о' | 'О' | 'и' | 'И'))
        }
        PinLatin => {
            prev_ok(text, abs_start, |c| matches!(c, 'd' | 'D'))
                && next_ok(text, abs_end, |c| matches!(c, 'c' | 'C' | 'к' | 'К'))
        }
        PinCyrillic => {
            prev_ok(text, abs_start, |_| false)
                && next_ok(text, abs_end, |c| matches!(c, 'к' | 'К'))
        }
    }
}

fn is_whole_kod_with_long_candidate(
    text: &str,
    abs_start: usize,
    abs_end: usize,
    pat_len: usize,
) -> bool {
    abs_end.saturating_sub(abs_start) == pat_len
        && text.get(..abs_start).and_then(|s| s.chars().next_back()).is_none_or(|c| !c.is_alphanumeric())
        && text.get(abs_end..).and_then(|s| s.chars().next()).is_none_or(|c| !c.is_alphanumeric())
        && has_long_nearby_candidate(text, abs_start, abs_end)
}

fn has_long_nearby_candidate(text: &str, kod_start: usize, kod_end: usize) -> bool {
    let bytes = text.as_bytes();
    let start_limit = kod_start.saturating_add(144).min(bytes.len());
    let mut i = kod_end;
    while i <= start_limit && i < bytes.len() {
        if !bytes.get(i).is_some_and(|&b| super::is_candidate_byte(b)) {
            i += 1;
            continue;
        }
        let tok_start = i;
        while bytes.get(i).is_some_and(|&b| super::is_candidate_byte(b)) {
            i += 1;
        }
        let Some(raw) = text.get(tok_start..i) else {
            continue;
        };
        let body = raw.trim_end_matches('.');
        let pad = if body.len() == raw.len() {
            text.get(i..)
                .map_or(0, |s| s.bytes().take(2).take_while(|&b| b == b'=').count())
        } else {
            0
        };
        let Some(val) = text.get(tok_start..tok_start + body.len() + pad) else {
            continue;
        };
        if val.len() >= 24
            && !val.contains('/')
            && !val.contains('.')
            && val.bytes().any(|b| b.is_ascii_digit())
            && !super::nearby::uuid(val)
        {
            return true;
        }
    }
    false
}

fn prev_ok(text: &str, pos: usize, extra: fn(char) -> bool) -> bool {
    text.get(..pos)
        .and_then(|s| s.chars().rev().find(|&c| !matches!(c, '_' | '-' | '.' | '/' | '\\')))
        .is_none_or(|c| !c.is_alphanumeric() || extra(c))
}

fn next_ok(text: &str, pos: usize, extra: fn(char) -> bool) -> bool {
    text.get(pos..)
        .and_then(|s| s.chars().find(|&c| !matches!(c, '_' | '-' | '.' | '/' | '\\')))
        .is_none_or(|c| !c.is_alphanumeric() || extra(c))
}

const fn fold_cyrillic_pair(b0: u8, b1: u8) -> (u8, u8) {
    match (b0, b1) {
        (0xD0, 0x81) | (0xD1, 0x91) => (0xD0, 0xB5),
        (0xD0, 0x90..=0x9F) => (0xD0, b1 + 0x20),
        (0xD0, 0xA0..=0xAF) => (0xD1, b1 - 0x20),
        other => other,
    }
}
