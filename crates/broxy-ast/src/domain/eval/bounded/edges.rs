//! Alternatives for the two ends of a word whose full text is unresolved.

use broxy_vault::{MAX_HANDLE_BYTES, is_tainted_text};

const MAX_EDGE_ALTERNATIVES: usize = 16;
const MAX_EDGE_BYTES: usize = MAX_EDGE_ALTERNATIVES * MAX_HANDLE_BYTES;

#[derive(Clone, Copy)]
enum Side {
    Head,
    Tail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Extent {
    Whole,
    Partial,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fragment {
    text: Box<str>,
    extent: Extent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Brace {
    Absent,
    Possible,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EdgeSet {
    Exact(Vec<Fragment>),
    Saturated(Brace),
}

/// A head and a tail from the same value must never be joined across its unknown middle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::domain) struct Edges {
    heads: EdgeSet,
    tails: EdgeSet,
}

impl Edges {
    // Bound the retained text of both sets together. Prefer summarizing an end
    // with no relevant brace, keeping the more informative end precise.
    fn bounded(heads: EdgeSet, tails: EdgeSet) -> Self {
        let head_bytes = heads.bytes();
        let tail_bytes = tails.bytes();
        if head_bytes + tail_bytes <= MAX_EDGE_BYTES {
            return Self { heads, tails };
        }
        let head = heads.brace(Side::Head);
        let tail = tails.brace(Side::Tail);
        if head == Brace::Absent || (tail == Brace::Possible && head_bytes >= tail_bytes) {
            Self {
                heads: EdgeSet::Saturated(head),
                tails,
            }
        } else {
            Self {
                heads,
                tails: EdgeSet::Saturated(tail),
            }
        }
    }

    pub(super) fn literal(text: &str) -> Self {
        Self {
            heads: EdgeSet::single(text, Side::Head, Extent::Whole),
            tails: EdgeSet::single(text, Side::Tail, Extent::Whole),
        }
    }

    pub(super) fn opaque(suffix: &str) -> Self {
        // An unresolved substitution is a barrier, even when its known suffix is empty.
        Self {
            heads: EdgeSet::single("", Side::Head, Extent::Partial),
            tails: EdgeSet::single(suffix, Side::Tail, Extent::Partial),
        }
    }

    pub(super) fn may_be_literal(&self, target: &str) -> bool {
        match &self.heads {
            EdgeSet::Saturated(_) => true,
            EdgeSet::Exact(heads) => heads
                .iter()
                .any(|part| part.extent == Extent::Whole && part.text.as_ref() == target),
        }
    }

    pub(super) fn join(&self, other: &Self) -> Self {
        Self::bounded(
            self.heads.union(&other.heads, Side::Head),
            self.tails.union(&other.tails, Side::Tail),
        )
    }

    pub(super) fn append(&self, right: &Self) -> Self {
        Self::bounded(
            self.heads.extend(&right.heads, Side::Head),
            right.tails.extend(&self.tails, Side::Tail),
        )
    }

    pub(super) fn taints_seam(&self, right: &Self) -> bool {
        // Every crossing handle needs an opening brace on the left and a closing
        // brace on the right. Saturation loses the spelling but retains this evidence.
        if self.tails.brace(Side::Tail) == Brace::Absent
            || right.heads.brace(Side::Head) == Brace::Absent
        {
            return false;
        }
        let (EdgeSet::Exact(tails), EdgeSet::Exact(heads)) = (&self.tails, &right.heads) else {
            return true;
        };
        tails.iter().any(|tail| {
            heads
                .iter()
                .any(|head| is_tainted_text(&format!("{}{}", tail.text, head.text)))
        })
    }
}

impl Fragment {
    fn new(text: &str, side: Side, extent: Extent) -> Self {
        let clipped = match side {
            Side::Head => text.split_at(text.floor_char_boundary(MAX_HANDLE_BYTES)).0,
            Side::Tail => {
                let start = text.len().saturating_sub(MAX_HANDLE_BYTES);
                text.split_at(text.ceil_char_boundary(start)).1
            }
        };
        Self {
            text: clipped.into(),
            extent: if text.len() == clipped.len() {
                extent
            } else {
                Extent::Partial
            },
        }
    }

    fn extend(&self, inner: &Self, side: Side) -> Self {
        if self.extent == Extent::Partial {
            return self.clone();
        }
        let text = match side {
            Side::Head => format!("{}{}", self.text, inner.text),
            Side::Tail => format!("{}{}", inner.text, self.text),
        };
        Self::new(&text, side, inner.extent)
    }
}

impl EdgeSet {
    fn single(text: &str, side: Side, extent: Extent) -> Self {
        Self::Exact(vec![Fragment::new(text, side, extent)])
    }

    fn union(&self, other: &Self, side: Side) -> Self {
        let (Self::Exact(left), Self::Exact(right)) = (self, other) else {
            return self.saturated(other, side);
        };
        self.limited(other, side, left.iter().chain(right).cloned())
    }

    fn extend(&self, inner: &Self, side: Side) -> Self {
        // Only whole outer alternatives can expose bytes of the inner word.
        let Self::Exact(outer) = self else {
            return self.saturated(inner, side);
        };
        if outer.iter().all(|part| part.extent == Extent::Partial) {
            return self.clone();
        }
        let Self::Exact(parts) = inner else {
            return self.saturated(inner, side);
        };
        let candidates = outer
            .iter()
            .flat_map(|a| parts.iter().map(move |b| a.extend(b, side)));
        self.limited(inner, side, candidates)
    }

    fn bytes(&self) -> usize {
        match self {
            Self::Exact(parts) => parts.iter().map(|part| part.text.len()).sum(),
            Self::Saturated(_) => 0,
        }
    }

    fn brace(&self, side: Side) -> Brace {
        let brace = match side {
            Side::Head => '}',
            Side::Tail => '{',
        };
        match self {
            Self::Exact(parts) if parts.iter().any(|part| part.text.contains(brace)) => {
                Brace::Possible
            }
            Self::Exact(_) => Brace::Absent,
            Self::Saturated(marker) => *marker,
        }
    }

    fn saturated(&self, other: &Self, side: Side) -> Self {
        // Check both complete input sets, including candidates beyond the limit.
        if self.brace(side) == Brace::Possible || other.brace(side) == Brace::Possible {
            Self::Saturated(Brace::Possible)
        } else {
            Self::Saturated(Brace::Absent)
        }
    }

    fn limited(
        &self,
        other: &Self,
        side: Side,
        candidates: impl Iterator<Item = Fragment>,
    ) -> Self {
        let mut parts = Vec::new();
        for part in candidates {
            if parts.contains(&part) {
                continue;
            }
            if parts.len() == MAX_EDGE_ALTERNATIVES {
                return self.saturated(other, side);
            }
            parts.push(part);
        }
        Self::Exact(parts)
    }
}
