use super::is_cjk;
use regex_automata::util::look::{Look, LookMatcher};

/// The first scalar of a retained window has the same word boundary as in the input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::domain) enum Left {
    Boundary,
    AsciiWord,
    AsciiLower,
    Underscore,
    UnicodeWord,
    UnicodeCjk,
    Punctuation(u8),
}

impl Left {
    pub fn word(self) -> bool {
        matches!(
            self,
            Self::AsciiWord
                | Self::AsciiLower
                | Self::Underscore
                | Self::UnicodeWord
                | Self::UnicodeCjk
        )
    }

    pub fn ascii_word(self) -> bool {
        matches!(self, Self::AsciiWord | Self::AsciiLower | Self::Underscore)
    }

    pub fn before(self, text: &str, start: usize) -> Self {
        if start == 0 {
            self
        } else {
            Self::after(&text[..start])
        }
    }
    pub fn after(text: &str) -> Self {
        match text.as_bytes().last().copied() {
            Some(b @ (b'+' | b'-' | b'/' | b'.' | b'=')) => Self::Punctuation(b),
            Some(b'_') => Self::Underscore,
            Some(b'a'..=b'z') => Self::AsciiLower,
            _ if !boundary(text, text.len()) => Self::Boundary,
            Some(b) if b.is_ascii() => Self::AsciiWord,
            _ if text.chars().next_back().is_some_and(is_cjk) => Self::UnicodeCjk,
            _ => Self::UnicodeWord,
        }
    }
}

pub(super) fn boundary(text: &str, pos: usize) -> bool {
    let bytes = text.as_bytes();
    let before = pos
        .checked_sub(1)
        .and_then(|i| bytes.get(i))
        .copied()
        .unwrap_or(0);
    let after = bytes.get(pos).copied().unwrap_or(0);
    if before.is_ascii() && after.is_ascii() {
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        return word(before) != word(after);
    }
    LookMatcher::new().matches(Look::WordUnicode, bytes, pos)
}
