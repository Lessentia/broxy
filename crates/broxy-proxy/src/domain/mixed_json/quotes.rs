//! Unified literal/delimiter/PEM tracking shared by short-transcript boundary proofs,
//! single-line isolation (`GapTracker`), and streaming mixed-output isolation.

use super::scan::{has_raw_prefix_before, is_single_quote_opener, rust_raw_string_opener};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LiteralState {
    #[default]
    Normal,
    Quoted {
        delimiter: u8,
        escaped: bool,
        raw_ambiguous: bool,
    },
    TripleDouble {
        escaped: bool,
    },
    TripleSingle {
        escaped: bool,
    },
    InRawRust(usize),
    /// Latched permanently fail-closed on ambiguous constructs (container closing an active
    /// outer literal, JS `${` inside backticks, or `\` inside language-ambiguous `r"` / `` ` ``).
    Poisoned,
}

impl LiteralState {
    const fn is_open(self) -> bool {
        !matches!(self, Self::Normal)
    }

    fn advance(&mut self, text: &str, mut brackets: Option<&mut Vec<u8>>) -> bool {
        let bytes = text.as_bytes();
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            match *self {
                Self::Poisoned => return true,
                Self::InRawRust(hashes) => {
                    if b == b'"'
                        && bytes
                            .get(i + 1..i + 1 + hashes)
                            .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                    {
                        *self = Self::Normal;
                        i += 1 + hashes;
                    } else {
                        i += 1;
                    }
                }
                Self::Quoted {
                    delimiter,
                    escaped,
                    raw_ambiguous,
                } => {
                    if raw_ambiguous && b == b'\\' {
                        *self = Self::Poisoned;
                        return true;
                    }
                    if delimiter == b'`' && bytes.get(i..i + 2) == Some(b"${") {
                        *self = Self::Poisoned;
                        return true;
                    }
                    if escaped {
                        *self = Self::Quoted {
                            delimiter,
                            escaped: false,
                            raw_ambiguous,
                        };
                    } else if b == b'\\' {
                        *self = Self::Quoted {
                            delimiter,
                            escaped: true,
                            raw_ambiguous,
                        };
                    } else if b == delimiter {
                        *self = Self::Normal;
                    }
                    i += 1;
                }
                Self::TripleDouble { escaped } => {
                    if escaped {
                        *self = Self::TripleDouble { escaped: false };
                        i += 1;
                    } else if b == b'\\' {
                        *self = Self::TripleDouble { escaped: true };
                        i += 1;
                    } else if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                        *self = Self::Normal;
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                Self::TripleSingle { escaped } => {
                    if escaped {
                        *self = Self::TripleSingle { escaped: false };
                        i += 1;
                    } else if b == b'\\' {
                        *self = Self::TripleSingle { escaped: true };
                        i += 1;
                    } else if bytes.get(i..i + 3) == Some(b"'''") {
                        *self = Self::Normal;
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                Self::Normal => {
                    let Some(next_i) = self.advance_normal(bytes, i, brackets.as_deref_mut())
                    else {
                        return false;
                    };
                    i = next_i;
                }
            }
        }
        true
    }

    fn advance_normal(
        &mut self,
        bytes: &[u8],
        i: usize,
        brackets: Option<&mut Vec<u8>>,
    ) -> Option<usize> {
        let b = *bytes.get(i)?;
        if bytes.get(i..i + 3) == Some(b"\"\"\"") {
            *self = Self::TripleDouble { escaped: false };
            return Some(i + 3);
        }
        if bytes.get(i..i + 3) == Some(b"'''") {
            *self = Self::TripleSingle { escaped: false };
            return Some(i + 3);
        }
        if let Some((hashes, next_i)) = rust_raw_string_opener(bytes, i) {
            *self = Self::InRawRust(hashes);
            return Some(next_i);
        }
        match b {
            b'"' => {
                *self = Self::Quoted {
                    delimiter: b'"',
                    escaped: false,
                    raw_ambiguous: has_raw_prefix_before(bytes, i),
                };
            }
            b'`' => {
                *self = Self::Quoted {
                    delimiter: b'`',
                    escaped: false,
                    raw_ambiguous: true,
                };
            }
            b'\'' if is_single_quote_opener(bytes, i) => {
                *self = Self::Quoted {
                    delimiter: b'\'',
                    escaped: false,
                    raw_ambiguous: has_raw_prefix_before(bytes, i),
                };
            }
            b'{' => {
                if let Some(stack) = brackets {
                    stack.push(b'}');
                }
            }
            b'[' => {
                if let Some(stack) = brackets {
                    stack.push(b']');
                }
            }
            b'}' | b']' => {
                if let Some(stack) = brackets
                    && stack.pop() != Some(b)
                {
                    return None;
                }
            }
            _ => {}
        }
        Some(i + 1)
    }

    /// Steps across a skipped JSON container (`{...}` / `[...]`) without concatenating gaps.
    fn advance_container(&mut self, container: &str) {
        // Every JSON container starts with `{` or `[`, consuming any trailing `\` escape.
        match self {
            Self::Normal | Self::Poisoned => return,
            Self::Quoted { escaped, .. }
            | Self::TripleDouble { escaped }
            | Self::TripleSingle { escaped } => *escaped = false,
            Self::InRawRust(_) => {}
        }
        if self.container_may_close_literal(container) {
            *self = Self::Poisoned;
        }
    }

    fn container_may_close_literal(self, container: &str) -> bool {
        match self {
            Self::Normal => false,
            Self::Poisoned => true,
            Self::Quoted { delimiter, .. } => container.as_bytes().contains(&delimiter),
            Self::TripleDouble { .. } => container.contains("\"\"\""),
            Self::TripleSingle { .. } => container.contains("'''"),
            Self::InRawRust(hashes) => contains_raw_rust_close(container.as_bytes(), hashes),
        }
    }
}

/// Tracks unclosed multi-line string/template/PEM contexts across physical lines and chunks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultilineQuoteState {
    literal: LiteralState,
    pem_depth: usize,
}

impl MultilineQuoteState {
    /// Returns true when any multi-line quote, JS template backtick, PEM block, or ambiguous
    /// literal state is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.literal.is_open() || self.pem_depth > 0
    }

    /// Advances delimiter and PEM state across `text` (must contain non-JSON gaps only).
    pub fn advance(&mut self, text: &str) {
        self.advance_pem(text);
        let _ = self.literal.advance(text, None);
    }

    /// Accounts for a stripped JSON container between non-JSON gaps without concatenating them.
    pub(crate) fn advance_container(&mut self, container: &str) {
        self.literal.advance_container(container);
    }

    fn advance_pem(&mut self, text: &str) {
        if !text.contains("-----BEGIN ") && !text.contains("-----END ") {
            return;
        }
        for line in text.lines() {
            if line.contains("-----BEGIN ") {
                self.pem_depth = self.pem_depth.saturating_add(1);
            }
            if line.contains("-----END ") {
                self.pem_depth = self.pem_depth.saturating_sub(1);
            }
        }
    }
}

/// Tracks single-line outer non-JSON quotes, raw strings, and brackets across skipped containers.
#[derive(Default)]
pub(super) struct GapTracker {
    literal: LiteralState,
    brackets: Vec<u8>,
}

impl GapTracker {
    pub(super) fn advance_gap(&mut self, gap: &str) -> bool {
        self.literal.advance(gap, Some(&mut self.brackets))
    }

    pub(super) fn advance_container(&mut self, container: &str) -> bool {
        self.literal.advance_container(container);
        !matches!(self.literal, LiteralState::Poisoned)
    }

    pub(super) fn is_balanced(&self) -> bool {
        self.literal == LiteralState::Normal && self.brackets.is_empty()
    }

    pub(super) fn is_balanced_gap(gap: &str) -> bool {
        let mut tracker = Self::default();
        tracker.advance_gap(gap) && tracker.is_balanced()
    }
}

fn contains_raw_rust_close(bytes: &[u8], hashes: usize) -> bool {
    let Some(len) = hashes.checked_add(1) else {
        return true;
    };
    bytes.windows(len).any(|window| {
        window
            .split_first()
            .is_some_and(|(&first, rest)| first == b'"' && rest.iter().all(|&c| c == b'#'))
    })
}
