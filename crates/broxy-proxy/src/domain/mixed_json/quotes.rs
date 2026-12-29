//! Unified literal/delimiter/PEM tracking shared by short-transcript boundary proofs,
//! single-line isolation (`GapTracker`), and streaming mixed-output isolation.

mod literal;
use literal::LiteralState;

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
        !self.literal.is_poisoned()
    }

    pub(super) fn is_balanced(&self) -> bool {
        self.literal.is_normal() && self.brackets.is_empty()
    }

    pub(super) fn is_balanced_gap(gap: &str) -> bool {
        let mut tracker = Self::default();
        tracker.advance_gap(gap) && tracker.is_balanced()
    }
}
