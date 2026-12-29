//! Keep enough of each edge to recognize a handle during later concatenation.

mod edges;

use super::{MAX_LITERAL_BYTES, TaintState, WordValue};
use ProtectedSymbol::{Cwd, Home};
use WordKind::{Bounded, Literal, Symbolic, Unknown};
use broxy_vault::is_tainted_text;
use edges::Edges;
use std::borrow::Cow;

/// Only this module can create or extend a resolved literal or path suffix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::domain) struct Text(String);

impl Text {
    pub(in crate::domain) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::domain) enum ProtectedSymbol {
    Home(Text),
    Cwd(Text),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::domain) enum WordKind {
    Literal(Text),
    Symbolic(ProtectedSymbol),
    Bounded(Edges),
    #[default]
    Unknown,
}

impl WordValue {
    pub(super) fn literal<'a>(input: impl Into<Cow<'a, str>>) -> Self {
        let text = input.into();
        let taint = TaintState::Clean.including(is_tainted_text(&text));
        Self {
            kind: WordKind::from_text(text),
            taint,
        }
    }

    pub(super) fn implicit(name: &str) -> Self {
        let kind = match name {
            "HOME" => Symbolic(Home(Text::default())),
            "PWD" => Symbolic(Cwd(Text::default())),
            _ => Unknown,
        };
        Self {
            kind,
            taint: TaintState::Clean,
        }
    }

    pub(super) fn join(&self, other: &Self) -> Self {
        Self {
            kind: self.kind.join(&other.kind),
            taint: self.taint.including(other.taint == TaintState::Tainted),
        }
    }

    pub(super) fn append(&mut self, part: Self) {
        self.taint = self.taint.including(part.taint == TaintState::Tainted);
        if part.kind.literal() == Some("") {
            return;
        }
        if self.kind.literal() == Some("") {
            self.kind = part.kind;
            return;
        }
        if self.taint == TaintState::Clean && self.kind.edges().taints_seam(&part.kind.edges()) {
            self.taint = TaintState::Tainted;
        }
        if let Some(text) = part.kind.literal()
            && self.kind.extend(text)
        {
            return;
        }
        self.kind = Bounded(self.kind.edges().append(&part.kind.edges()));
    }
}

impl WordKind {
    pub(in crate::domain) fn from_literal(text: Option<&str>) -> Self {
        text.map_or(Unknown, Self::from_text)
    }

    pub(in crate::domain) fn from_text<'a>(input: impl Into<Cow<'a, str>>) -> Self {
        let text = input.into();
        if text.len() <= MAX_LITERAL_BYTES {
            return Literal(Text(text.into_owned()));
        }
        Bounded(Edges::literal(&text))
    }

    pub(in crate::domain) fn literal(&self) -> Option<&str> {
        match self {
            Literal(text) => Some(text.as_str()),
            Symbolic(_) | Bounded(_) | Unknown => None,
        }
    }

    pub(in crate::domain) fn may_be_literal(&self, target: &str) -> bool {
        match self {
            Literal(text) => text.as_str() == target,
            Bounded(edges) => edges.may_be_literal(target),
            Unknown => true,
            Symbolic(_) => false,
        }
    }

    pub(super) fn into_literal(self) -> Option<String> {
        match self {
            Literal(text) => Some(text.0),
            Symbolic(_) | Bounded(_) | Unknown => None,
        }
    }

    pub(in crate::domain) fn path_suffix(&self) -> Option<&str> {
        match self {
            Literal(text) | Symbolic(Home(text) | Cwd(text)) => Some(text.as_str()),
            Bounded(_) | Unknown => None,
        }
    }

    fn edges(&self) -> Cow<'_, Edges> {
        match self {
            Literal(text) => Cow::Owned(Edges::literal(text.as_str())),
            Symbolic(Home(text) | Cwd(text)) => Cow::Owned(Edges::opaque(text.as_str())),
            Bounded(edges) => Cow::Borrowed(edges),
            Unknown => Cow::Owned(Edges::opaque("")),
        }
    }

    fn join(&self, other: &Self) -> Self {
        if self == other {
            return self.clone();
        }
        Bounded(self.edges().join(&other.edges()))
    }

    fn extend(&mut self, right: &str) -> bool {
        let left = match self {
            Literal(text) => text,
            Symbolic(Home(text) | Cwd(text)) => {
                if text.0.is_empty() && !right.starts_with('/') {
                    return false;
                }
                text
            }
            Bounded(_) | Unknown => return false,
        };
        if left.0.len().saturating_add(right.len()) > MAX_LITERAL_BYTES {
            return false;
        }
        left.0.push_str(right);
        true
    }
}
