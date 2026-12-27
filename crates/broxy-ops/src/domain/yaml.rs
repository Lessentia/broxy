//! Compose canonical node IDs from parser events. A collection stores one ID per
//! edge, so aliases need neither recursive expansion nor subtree cloning.
//! Unanchored non-key values bypass canonical interning while still enforcing
//! local mapping-key uniqueness, explicit core-schema scalar tags, and anchors.
mod scalar;

use saphyr_parser::{Event, Marker, Parser, Span, Tag};
use scalar::{BigIntKind, BigIntMode, TagKey};
use std::collections::{BTreeMap, HashMap, HashSet};

type Id = usize;

#[derive(Debug, PartialEq, Eq, Hash)]
enum Node {
    Sequence(TagKey, Vec<Id>),
    Mapping(TagKey, BTreeMap<Id, Id>),
    // YAML leaves equality of recursive nodes implementation-defined. Back
    // edges use anchor identity, so repeated aliases always compare equal.
    OpenAnchor(usize),
}

enum InternedSlot {
    Key,
    ValueFor(Id),
}

enum InternedChildren {
    Sequence(Vec<Id>),
    Mapping {
        entries: BTreeMap<Id, Id>,
        next: InternedSlot,
    },
}

struct InternedFrame {
    tag: TagKey,
    anchor: usize,
    start: Marker,
    children: InternedChildren,
}

#[derive(Clone, Copy)]
enum UninternedSlot {
    Key,
    Value,
}

enum Frame {
    Interned(InternedFrame),
    UninternedSeq,
    UninternedMap {
        keys: HashSet<Id>,
        next: UninternedSlot,
    },
}

enum Collection {
    Mapping,
    Sequence,
}

#[derive(Default, Clone, Copy)]
enum BigIntState {
    #[default]
    SplitClean,
    SplitWithDecimal,
    UnifiedHex,
}

impl BigIntState {
    fn mode(self) -> BigIntMode {
        match self {
            Self::SplitClean | Self::SplitWithDecimal => BigIntMode::Split,
            Self::UnifiedHex => BigIntMode::UnifiedHex,
        }
    }

    fn observe(&mut self, kind: BigIntKind) -> Result<(), KeyError> {
        match (*self, kind) {
            (Self::SplitClean, BigIntKind::Decimal) => *self = Self::SplitWithDecimal,
            (Self::SplitClean, BigIntKind::Radix) => *self = Self::UnifiedHex,
            (Self::SplitWithDecimal, BigIntKind::Radix) => return Err(KeyError::NeedsUnifiedHex),
            (Self::SplitWithDecimal, BigIntKind::Decimal)
            | (Self::UnifiedHex, BigIntKind::Decimal | BigIntKind::Radix) => (),
        }
        Ok(())
    }
}

#[derive(Default)]
struct Document {
    stack: Vec<Frame>,
    scalars: HashMap<TagKey, HashMap<String, Id>>,
    nodes: HashMap<Node, Id>,
    anchors: HashMap<usize, Id>,
    next_id: Id,
    base_state: BigIntState,
    big_ints: BigIntState,
}

enum KeyError {
    Duplicate(Span),
    Invalid(String),
    NeedsUnifiedHex,
}

pub(super) fn validate(input: &str) -> Result<(), String> {
    if validate_pass(input, BigIntState::SplitClean)?.is_some() {
        return Ok(());
    }
    validate_pass(input, BigIntState::UnifiedHex).map(|_| ())
}

fn validate_pass(input: &str, state: BigIntState) -> Result<Option<()>, String> {
    let mut doc = Document::new(state);
    for event in Parser::new_from_str(input) {
        let (event, span) = event.map_err(|e| e.to_string())?;
        if let Err(error) = doc.event(event, span) {
            return match error {
                KeyError::NeedsUnifiedHex => Ok(None),
                KeyError::Duplicate(mark) => Err(duplicate(input, mark)),
                KeyError::Invalid(problem) => Err(format!(
                    "{problem} at line {} column {}",
                    span.start.line(),
                    span.start.col() + 1
                )),
            };
        }
    }
    Ok(Some(()))
}

fn duplicate(input: &str, span: Span) -> String {
    let mark = span.start;
    let key: String = input
        .chars()
        .skip(mark.index())
        .take(span.len().min(48))
        .collect();
    format!(
        "duplicate mapping key {key:?} at line {} column {}",
        mark.line(),
        mark.col() + 1
    )
}

fn push_interned(children: &mut InternedChildren, id: Id, span: Span) -> Result<(), KeyError> {
    match children {
        InternedChildren::Sequence(items) => items.push(id),
        InternedChildren::Mapping { entries, next } => match *next {
            InternedSlot::Key => {
                if entries.contains_key(&id) {
                    return Err(KeyError::Duplicate(span));
                }
                *next = InternedSlot::ValueFor(id);
            }
            InternedSlot::ValueFor(key) => {
                entries.insert(key, id);
                *next = InternedSlot::Key;
            }
        },
    }
    Ok(())
}

impl Document {
    fn new(base_state: BigIntState) -> Self {
        Self {
            base_state,
            big_ints: base_state,
            ..Self::default()
        }
    }

    fn scalar_id(&mut self, tag: TagKey, value: &str) -> Id {
        let bucket = self.scalars.entry(tag).or_default();
        if let Some(&id) = bucket.get(value) {
            return id;
        }
        let id = self.next_id;
        self.next_id += 1;
        bucket.insert(value.to_owned(), id);
        id
    }

    fn node_id(&mut self, node: Node) -> Id {
        if let Some(&id) = self.nodes.get(&node) {
            return id;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.nodes.insert(node, id);
        id
    }

    fn anchor(&mut self, anchor: usize, id: Id) {
        if anchor != 0 {
            self.anchors.insert(anchor, id);
        }
    }

    fn needs_id(&self, anchor: usize) -> bool {
        if anchor != 0 {
            return true;
        }
        match self.stack.last() {
            None | Some(Frame::UninternedSeq) => false,
            Some(Frame::Interned(_)) => true,
            Some(Frame::UninternedMap { next, .. }) => matches!(next, UninternedSlot::Key),
        }
    }

    fn event(&mut self, event: Event<'_>, span: Span) -> Result<(), KeyError> {
        let mark = span.start;
        match event {
            Event::MappingStart(a, t) => self.open(a, t.as_deref(), mark, Collection::Mapping),
            Event::SequenceStart(a, t) => self.open(a, t.as_deref(), mark, Collection::Sequence),
            Event::MappingEnd | Event::SequenceEnd => return self.close(span.end),
            Event::Scalar(value, style, anchor, tag) => {
                if self.needs_id(anchor) {
                    let (tag, value, big_int) =
                        scalar::resolve(&value, style, tag.as_deref(), self.big_ints.mode())
                            .map_err(KeyError::Invalid)?;
                    if let Some(kind) = big_int {
                        self.big_ints.observe(kind)?;
                    }
                    let id = self.scalar_id(tag, value.as_ref());
                    self.anchor(anchor, id);
                    return self.child(Some(id), span);
                }
                if let Some(tag) = tag.as_deref() {
                    scalar::validate_tagged(&value, tag).map_err(KeyError::Invalid)?;
                }
                return self.child(None, span);
            }
            Event::Alias(anchor) => {
                let id = *self
                    .anchors
                    .get(&anchor)
                    .ok_or_else(|| KeyError::Invalid("unknown anchor".into()))?;
                return self.child(self.needs_id(0).then_some(id), span);
            }
            Event::DocumentEnd => *self = Self::new(self.base_state),
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) => (),
        }
        Ok(())
    }

    fn open(&mut self, anchor: usize, tag: Option<&Tag>, start: Marker, kind: Collection) {
        if !self.needs_id(anchor) {
            self.stack.push(match kind {
                Collection::Sequence => Frame::UninternedSeq,
                Collection::Mapping => Frame::UninternedMap {
                    keys: HashSet::new(),
                    next: UninternedSlot::Key,
                },
            });
            return;
        }
        if anchor != 0 {
            let id = self.node_id(Node::OpenAnchor(anchor));
            self.anchor(anchor, id);
        }
        let (default, children) = match kind {
            Collection::Sequence => (TagKey::Seq, InternedChildren::Sequence(Vec::new())),
            Collection::Mapping => (
                TagKey::Map,
                InternedChildren::Mapping {
                    entries: BTreeMap::new(),
                    next: InternedSlot::Key,
                },
            ),
        };
        let tag = tag.and_then(TagKey::from_tag).unwrap_or(default);
        self.stack.push(Frame::Interned(InternedFrame {
            tag,
            anchor,
            start,
            children,
        }));
    }

    fn close(&mut self, end: Marker) -> Result<(), KeyError> {
        let frame = self
            .stack
            .pop()
            .ok_or_else(|| KeyError::Invalid("unmatched collection end".into()))?;
        match frame {
            Frame::Interned(frame) => {
                let node = match frame.children {
                    InternedChildren::Sequence(items) => Node::Sequence(frame.tag, items),
                    InternedChildren::Mapping {
                        entries,
                        next: InternedSlot::Key,
                    } => Node::Mapping(frame.tag, entries),
                    InternedChildren::Mapping {
                        next: InternedSlot::ValueFor(_),
                        ..
                    } => return Err(KeyError::Invalid("missing mapping value".into())),
                };
                let id = self.node_id(node);
                self.anchor(frame.anchor, id);
                self.child(Some(id), Span::new(frame.start, end))
            }
            Frame::UninternedSeq
            | Frame::UninternedMap {
                next: UninternedSlot::Key,
                ..
            } => self.child(None, Span::new(end, end)),
            Frame::UninternedMap {
                next: UninternedSlot::Value,
                ..
            } => Err(KeyError::Invalid("missing mapping value".into())),
        }
    }

    fn child(&mut self, id: Option<Id>, span: Span) -> Result<(), KeyError> {
        let Some(parent) = self.stack.last_mut() else {
            return Ok(());
        };
        match (parent, id) {
            (Frame::Interned(frame), Some(id)) => push_interned(&mut frame.children, id, span),
            (Frame::UninternedSeq, Some(_) | None) => Ok(()),
            (Frame::UninternedMap { keys, next }, id) => match (*next, id) {
                (UninternedSlot::Key, Some(id)) => {
                    if !keys.insert(id) {
                        return Err(KeyError::Duplicate(span));
                    }
                    *next = UninternedSlot::Value;
                    Ok(())
                }
                (UninternedSlot::Value, Some(_) | None) => {
                    *next = UninternedSlot::Key;
                    Ok(())
                }
                (UninternedSlot::Key, None) => {
                    Err(KeyError::Invalid("unexpected uninterned child".into()))
                }
            },
            (Frame::Interned(_), None) => {
                Err(KeyError::Invalid("unexpected uninterned child".into()))
            }
        }
    }
}
