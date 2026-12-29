//! Single unified fail-closed literal/delimiter state machine shared by `MultilineQuoteState`
//! and `GapTracker`.

use super::super::scan::{
    has_f_prefix_before, has_raw_prefix_before, is_single_quote_opener, rust_raw_string_opener,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuoteLead {
    Plain,
    Escaped,
    PendingDollar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuoteFlavor {
    Plain,
    RawAmbiguous,
    Interpolated,
    RawInterpolated,
}

impl QuoteFlavor {
    const fn from_flags(raw: bool, interp: bool) -> Self {
        match (raw, interp) {
            (false, false) => Self::Plain,
            (true, false) => Self::RawAmbiguous,
            (false, true) => Self::Interpolated,
            (true, true) => Self::RawInterpolated,
        }
    }

    const fn is_raw_ambiguous(self) -> bool {
        matches!(self, Self::RawAmbiguous | Self::RawInterpolated)
    }

    const fn is_interpolated(self) -> bool {
        matches!(self, Self::Interpolated | Self::RawInterpolated)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QuotedState {
    delimiter: u8,
    lead: QuoteLead,
    flavor: QuoteFlavor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TripleState {
    quote: u8,
    escaped: bool,
    f_interp: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Kind {
    #[default]
    Normal,
    Quoted(QuotedState),
    Triple(TripleState),
    InRawRust(usize),
    /// Latched permanently fail-closed on ambiguous constructs (container closing an active
    /// outer literal, JS `${` / Python f-string `{`, or language-ambiguous escapes).
    Poisoned,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct LiteralState {
    kind: Kind,
    skipped_apostrophe: bool,
}

impl LiteralState {
    pub(super) const fn is_open(self) -> bool {
        !matches!(self.kind, Kind::Normal)
    }

    pub(super) const fn is_normal(self) -> bool {
        matches!(self.kind, Kind::Normal)
    }

    pub(super) const fn is_poisoned(self) -> bool {
        matches!(self.kind, Kind::Poisoned)
    }

    pub(super) fn advance(&mut self, text: &str, mut brackets: Option<&mut Vec<u8>>) -> bool {
        let bytes = text.as_bytes();
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            match self.kind {
                Kind::Poisoned => return true,
                Kind::InRawRust(hashes) => match self.advance_raw_rust(bytes, i, b, hashes) {
                    Some(next_i) => i = next_i,
                    None => return true,
                },
                Kind::Quoted(q) => match self.advance_quoted(bytes, i, b, q) {
                    Some(next_i) => i = next_i,
                    None => return true,
                },
                Kind::Triple(t) => match self.advance_triple(bytes, i, b, t) {
                    Some(next_i) => i = next_i,
                    None => return true,
                },
                Kind::Normal => {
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

    fn advance_raw_rust(&mut self, bytes: &[u8], i: usize, b: u8, hashes: usize) -> Option<usize> {
        let Some(end) = i.checked_add(1).and_then(|s| s.checked_add(hashes)) else {
            self.kind = Kind::Poisoned;
            return None;
        };
        if b == b'"'
            && bytes
                .get(i + 1..end)
                .is_some_and(|s| s.iter().all(|&c| c == b'#'))
        {
            self.kind = Kind::Normal;
            Some(end)
        } else {
            Some(i + 1)
        }
    }

    fn advance_quoted(
        &mut self,
        bytes: &[u8],
        i: usize,
        b: u8,
        mut q: QuotedState,
    ) -> Option<usize> {
        let js_interp = q.delimiter == b'`'
            && ((q.lead == QuoteLead::PendingDollar && b == b'{')
                || bytes.get(i..i + 2) == Some(b"${"));
        if (q.flavor.is_raw_ambiguous() && b == b'\\')
            || (q.flavor.is_interpolated() && b == b'{')
            || js_interp
        {
            self.kind = Kind::Poisoned;
            return None;
        }
        match q.lead {
            QuoteLead::Escaped => {
                if q.delimiter == b'\'' && b == b'\'' {
                    self.kind = Kind::Poisoned;
                    return None;
                }
                q.lead = QuoteLead::Plain;
                self.kind = Kind::Quoted(q);
            }
            QuoteLead::Plain | QuoteLead::PendingDollar => {
                if b == b'\\' {
                    q.lead = QuoteLead::Escaped;
                    self.kind = Kind::Quoted(q);
                } else if b == q.delimiter {
                    self.kind = Kind::Normal;
                } else if q.delimiter == b'`' {
                    q.lead = if b == b'$' {
                        QuoteLead::PendingDollar
                    } else {
                        QuoteLead::Plain
                    };
                    self.kind = Kind::Quoted(q);
                }
            }
        }
        Some(i + 1)
    }

    fn advance_triple(
        &mut self,
        bytes: &[u8],
        i: usize,
        b: u8,
        mut t: TripleState,
    ) -> Option<usize> {
        let close = if t.quote == b'"' { b"\"\"\"" } else { b"'''" };
        if t.f_interp && b == b'{' {
            self.kind = Kind::Poisoned;
            return None;
        }
        if t.escaped {
            if b == t.quote {
                self.kind = Kind::Poisoned;
                return None;
            }
            t.escaped = false;
            self.kind = Kind::Triple(t);
            Some(i + 1)
        } else if b == b'\\' {
            t.escaped = true;
            self.kind = Kind::Triple(t);
            Some(i + 1)
        } else if bytes.get(i..i + 3) == Some(close) {
            let ambiguous = bytes.get(i + 3) == Some(&t.quote);
            self.kind = if ambiguous {
                Kind::Poisoned
            } else {
                Kind::Normal
            };
            (!ambiguous).then_some(i + 3)
        } else {
            Some(i + 1)
        }
    }

    fn advance_normal(
        &mut self,
        bytes: &[u8],
        i: usize,
        brackets: Option<&mut Vec<u8>>,
    ) -> Option<usize> {
        let b = *bytes.get(i)?;
        if bytes.get(i..i + 3) == Some(b"\"\"\"") || bytes.get(i..i + 3) == Some(b"'''") {
            self.kind = if self.skipped_apostrophe || bytes.get(i + 3) == Some(&b) {
                Kind::Poisoned
            } else {
                Kind::Triple(TripleState {
                    quote: b,
                    escaped: false,
                    f_interp: has_f_prefix_before(bytes, i),
                })
            };
            return Some(i + 3);
        }
        if let Some((hashes, next_i)) = rust_raw_string_opener(bytes, i) {
            self.kind = if self.skipped_apostrophe {
                Kind::Poisoned
            } else {
                Kind::InRawRust(hashes)
            };
            return Some(next_i);
        }
        match b {
            b'"' => {
                self.kind = if self.skipped_apostrophe {
                    Kind::Poisoned
                } else {
                    Kind::Quoted(QuotedState {
                        delimiter: b'"',
                        lead: QuoteLead::Plain,
                        flavor: QuoteFlavor::from_flags(
                            has_raw_prefix_before(bytes, i),
                            has_f_prefix_before(bytes, i),
                        ),
                    })
                };
            }
            b'`' => {
                self.kind = if self.skipped_apostrophe {
                    Kind::Poisoned
                } else {
                    Kind::Quoted(QuotedState {
                        delimiter: b'`',
                        lead: QuoteLead::Plain,
                        flavor: QuoteFlavor::RawAmbiguous,
                    })
                };
            }
            b'\'' if is_single_quote_opener(bytes, i) => {
                self.kind = if self.skipped_apostrophe {
                    Kind::Poisoned
                } else {
                    Kind::Quoted(QuotedState {
                        delimiter: b'\'',
                        lead: QuoteLead::Plain,
                        flavor: QuoteFlavor::from_flags(
                            has_raw_prefix_before(bytes, i),
                            has_f_prefix_before(bytes, i),
                        ),
                    })
                };
            }
            b'\'' => self.skipped_apostrophe = true,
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

    pub(super) fn advance_container(&mut self, container: &str) {
        if self.container_may_close_literal(container) {
            self.kind = Kind::Poisoned;
            return;
        }
        match &mut self.kind {
            Kind::Normal | Kind::Poisoned | Kind::InRawRust(_) => {}
            Kind::Quoted(q) => q.lead = QuoteLead::Plain,
            Kind::Triple(t) => t.escaped = false,
        }
    }

    fn container_may_close_literal(self, container: &str) -> bool {
        match self.kind {
            Kind::Normal => self.skipped_apostrophe && container.as_bytes().contains(&b'\''),
            Kind::Poisoned => true,
            Kind::Quoted(q) => {
                container.as_bytes().contains(&q.delimiter)
                    || (q.flavor.is_interpolated() && container.contains('{'))
                    || (q.delimiter == b'`'
                        && (container.contains("${")
                            || (q.lead == QuoteLead::PendingDollar && container.starts_with('{'))))
            }
            Kind::Triple(t) => {
                let close = if t.quote == b'"' { "\"\"\"" } else { "'''" };
                container.contains(close) || (t.f_interp && container.contains('{'))
            }
            Kind::InRawRust(hashes) => contains_raw_rust_close(container.as_bytes(), hashes),
        }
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
