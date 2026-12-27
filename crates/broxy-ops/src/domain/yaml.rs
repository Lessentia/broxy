//! Compose canonical node IDs from parser events. A collection stores one ID per
//! edge, so aliases need neither recursive expansion nor subtree cloning.
//! Unanchored non-key values bypass canonical interning while still enforcing
//! local mapping-key uniqueness, explicit core-schema scalar tags, and anchors.
mod scalar;

use saphyr_parser::{Event, Marker, Parser, Span, Tag};
use scalar::TagKey;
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

#[derive(Default)]
struct Document {
    stack: Vec<Frame>,
    scalars: HashMap<TagKey, HashMap<String, Id>>,
    nodes: HashMap<Node, Id>,
    anchors: HashMap<usize, Id>,
    next_id: Id,
}

enum KeyError {
    Duplicate(Span),
    Invalid(String),
}

pub(super) fn validate(input: &str) -> Result<(), String> {
    let mut doc = Document::default();
    for event in Parser::new_from_str(input) {
        let (event, span) = event.map_err(|e| e.to_string())?;
        if let Err(error) = doc.event(event, span) {
            return Err(match error {
                KeyError::Duplicate(mark) => duplicate(input, mark),
                KeyError::Invalid(problem) => format!(
                    "{problem} at line {} column {}",
                    span.start.line(),
                    span.start.col() + 1
                ),
            });
        }
    }
    Ok(())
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

impl Document {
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
            Event::MappingStart(anchor, tag) => self.open_mapping(anchor, tag.as_deref(), mark),
            Event::SequenceStart(anchor, tag) => self.open_sequence(anchor, tag.as_deref(), mark),
            Event::MappingEnd | Event::SequenceEnd => return self.close(span.end),
            Event::Scalar(value, style, anchor, tag) => {
                if self.needs_id(anchor) {
                    let (tag, value) = scalar::resolve(&value, style, tag.as_deref())
                        .map_err(KeyError::Invalid)?;
                    let id = self.scalar_id(tag, value.as_ref());
                    self.anchor(anchor, id);
                    return self.child_interned(id, span);
                }
                if let Some(tag) = tag.as_deref() {
                    scalar::validate_tagged(&value, tag).map_err(KeyError::Invalid)?;
                }
                return self.child_uninterned();
            }
            Event::Alias(anchor) => {
                let id = *self
                    .anchors
                    .get(&anchor)
                    .ok_or_else(|| KeyError::Invalid("unknown anchor".into()))?;
                if self.needs_id(0) {
                    return self.child_interned(id, span);
                }
                return self.child_uninterned();
            }
            Event::DocumentEnd => *self = Self::default(),
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) => (),
        }
        Ok(())
    }

    fn open_mapping(&mut self, anchor: usize, tag: Option<&Tag>, start: Marker) {
        if self.needs_id(anchor) {
            self.open_interned(
                anchor,
                tag,
                start,
                InternedChildren::Mapping {
                    entries: BTreeMap::new(),
                    next: InternedSlot::Key,
                },
            );
        } else {
            self.stack.push(Frame::UninternedMap {
                keys: HashSet::new(),
                next: UninternedSlot::Key,
            });
        }
    }

    fn open_sequence(&mut self, anchor: usize, tag: Option<&Tag>, start: Marker) {
        if self.needs_id(anchor) {
            self.open_interned(anchor, tag, start, InternedChildren::Sequence(Vec::new()));
        } else {
            self.stack.push(Frame::UninternedSeq);
        }
    }

    fn open_interned(
        &mut self,
        anchor: usize,
        tag: Option<&Tag>,
        start: Marker,
        children: InternedChildren,
    ) {
        if anchor != 0 {
            let id = self.node_id(Node::OpenAnchor(anchor));
            self.anchor(anchor, id);
        }
        let default = match children {
            InternedChildren::Sequence(_) => TagKey::Seq,
            InternedChildren::Mapping { .. } => TagKey::Map,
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
                self.child_interned(id, Span::new(frame.start, end))
            }
            Frame::UninternedSeq
            | Frame::UninternedMap {
                next: UninternedSlot::Key,
                ..
            } => self.child_uninterned(),
            Frame::UninternedMap {
                next: UninternedSlot::Value,
                ..
            } => Err(KeyError::Invalid("missing mapping value".into())),
        }
    }

    fn child_interned(&mut self, id: Id, span: Span) -> Result<(), KeyError> {
        let Some(parent) = self.stack.last_mut() else {
            return Ok(());
        };
        match parent {
            Frame::Interned(frame) => match &mut frame.children {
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
            },
            Frame::UninternedSeq => (),
            Frame::UninternedMap { keys, next } => match next {
                UninternedSlot::Key => {
                    if !keys.insert(id) {
                        return Err(KeyError::Duplicate(span));
                    }
                    *next = UninternedSlot::Value;
                }
                UninternedSlot::Value => *next = UninternedSlot::Key,
            },
        }
        Ok(())
    }

    fn child_uninterned(&mut self) -> Result<(), KeyError> {
        let Some(parent) = self.stack.last_mut() else {
            return Ok(());
        };
        match parent {
            Frame::UninternedSeq => Ok(()),
            Frame::UninternedMap {
                next: next @ UninternedSlot::Value,
                ..
            } => {
                *next = UninternedSlot::Key;
                Ok(())
            }
            Frame::Interned(_)
            | Frame::UninternedMap {
                next: UninternedSlot::Key,
                ..
            } => Err(KeyError::Invalid("unexpected uninterned child".into())),
        }
    }
}
