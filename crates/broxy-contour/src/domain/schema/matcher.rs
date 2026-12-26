//! Precompiled exact-lookup and byte-level Aho-Corasick matcher for schema classification.
use super::{RuleTier, to_lowercase_cow};
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};

/// Winning lexicon hit ordered strictly by `(tier, needle_idx)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RuleHit {
    pub(super) tier: RuleTier,
    needle_idx: usize,
    pub(super) needle: &'static str,
}

impl RuleHit {
    fn is_better_than(self, other: Self) -> bool {
        (self.tier, self.needle_idx) < (other.tier, other.needle_idx)
    }
}

#[derive(Debug, Clone, Copy)]
enum MatchKind {
    Raw,
    Compact,
}

#[derive(Debug, Clone, Copy)]
enum ScanMode {
    RawOnly,
    CompactOnly,
    Both,
}

#[derive(Default)]
struct AcNode {
    edges: Vec<(u8, usize)>,
    fail: usize,
    best_raw: Option<RuleHit>,
    best_compact: Option<RuleHit>,
}

struct AcMatcher {
    nodes: Vec<AcNode>,
    root_next: [usize; 256],
}

impl AcMatcher {
    fn new() -> Self {
        Self {
            nodes: vec![AcNode::default()],
            root_next: [0; 256],
        }
    }

    fn insert(&mut self, pattern: &[u8], hit: RuleHit, kind: MatchKind) {
        let mut state = 0usize;
        for &byte in pattern {
            let existing = self
                .nodes
                .get(state)
                .and_then(|n| find_edge(&n.edges, byte));
            state = if let Some(next) = existing {
                next
            } else {
                let next = self.nodes.len();
                self.nodes.push(AcNode::default());
                if let Some(node) = self.nodes.get_mut(state) {
                    node.edges.push((byte, next));
                }
                next
            };
        }
        if let Some(node) = self.nodes.get_mut(state) {
            match kind {
                MatchKind::Raw => node.best_raw = better_hit(node.best_raw, Some(hit)),
                MatchKind::Compact => node.best_compact = better_hit(node.best_compact, Some(hit)),
            }
        }
    }

    fn build_failures(&mut self) {
        let mut queue = VecDeque::new();
        let root_edges = self.nodes.first().map_or(0, |root| root.edges.len());
        for edge_idx in 0..root_edges {
            let Some(&(byte, child)) = self.nodes.first().and_then(|r| r.edges.get(edge_idx))
            else {
                continue;
            };
            if let Some(slot) = self.root_next.get_mut(usize::from(byte)) {
                *slot = child;
            }
            queue.push_back(child);
        }
        while let Some(state) = queue.pop_front() {
            self.propagate_state(state, &mut queue);
        }
    }

    fn propagate_state(&mut self, state: usize, queue: &mut VecDeque<usize>) {
        let Some(node) = self.nodes.get(state) else {
            return;
        };
        let (fail_state, edge_count) = (node.fail, node.edges.len());
        let (fail_raw, fail_compact) = self
            .nodes
            .get(fail_state)
            .map_or((None, None), |f| (f.best_raw, f.best_compact));
        if let Some(cur) = self.nodes.get_mut(state) {
            cur.best_raw = better_hit(cur.best_raw, fail_raw);
            cur.best_compact = better_hit(cur.best_compact, fail_compact);
        }
        for edge_idx in 0..edge_count {
            let Some(&(byte, child)) = self.nodes.get(state).and_then(|n| n.edges.get(edge_idx))
            else {
                continue;
            };
            let child_fail = self.step_from(fail_state, byte);
            if let Some(child_node) = self.nodes.get_mut(child) {
                child_node.fail = child_fail;
            }
            queue.push_back(child);
        }
    }

    fn step_from(&self, mut state: usize, byte: u8) -> usize {
        loop {
            if state == 0 {
                return self.root_next.get(usize::from(byte)).copied().unwrap_or(0);
            }
            let Some(node) = self.nodes.get(state) else {
                return 0;
            };
            if let Some(next) = find_edge(&node.edges, byte) {
                return next;
            }
            state = node.fail;
        }
    }

    fn node_hit(&self, state: usize, mode: ScanMode) -> Option<RuleHit> {
        let node = self.nodes.get(state)?;
        match mode {
            ScanMode::RawOnly => node.best_raw,
            ScanMode::CompactOnly => node.best_compact,
            ScanMode::Both => better_hit(node.best_raw, node.best_compact),
        }
    }

    fn scan(&self, bytes: &[u8], mode: ScanMode) -> Option<RuleHit> {
        let mut state = 0usize;
        let mut best = self.node_hit(0, mode);
        for &byte in bytes {
            state = self.step_from(state, byte);
            best = better_hit(best, self.node_hit(state, mode));
        }
        best
    }
}

/// Precompiled matcher combining O(1) exact lookups with O(n) Aho-Corasick substring scanning.
pub(super) struct CompiledMatcher {
    exact_raw: BTreeMap<&'static str, RuleHit>,
    exact_compact: BTreeMap<String, RuleHit>,
    substr: AcMatcher,
}

impl CompiledMatcher {
    pub(super) fn compile(
        exact_tiers: &[(RuleTier, &'static [&'static str])],
        substr_tiers: &[(RuleTier, &'static [&'static str])],
    ) -> Self {
        let (exact_raw, exact_compact) = compile_exact_maps(exact_tiers);
        let substr = compile_substr_automaton(substr_tiers);
        Self {
            exact_raw,
            exact_compact,
            substr,
        }
    }

    pub(super) fn find_best(&self, field_name: &str) -> Option<RuleHit> {
        let raw_lower = to_lowercase_cow(field_name);
        let compact = compact_alnum_cow(&raw_lower);

        let mut best = self.exact_compact.get(compact.as_ref()).copied();
        let mut check_word = |word: &str| {
            best = better_hit(best, self.exact_raw.get(word).copied());
        };
        match &raw_lower {
            Cow::Borrowed(ascii_lower) => for_each_ascii_token(ascii_lower, &mut check_word),
            Cow::Owned(_) => for_each_unicode_token(field_name, &mut check_word),
        }
        if best.is_some_and(|hit| hit.tier == RuleTier::DirectPiiIdExact) {
            return best;
        }
        let substr_hit = match &compact {
            Cow::Borrowed(_) => self.substr.scan(raw_lower.as_bytes(), ScanMode::Both),
            Cow::Owned(compact_str) => better_hit(
                self.substr.scan(raw_lower.as_bytes(), ScanMode::RawOnly),
                self.substr
                    .scan(compact_str.as_bytes(), ScanMode::CompactOnly),
            ),
        };
        better_hit(best, substr_hit)
    }
}

fn compile_exact_maps(
    exact_tiers: &[(RuleTier, &'static [&'static str])],
) -> (BTreeMap<&'static str, RuleHit>, BTreeMap<String, RuleHit>) {
    let mut exact_raw = BTreeMap::new();
    let mut exact_compact = BTreeMap::new();
    for &(tier, needles) in exact_tiers {
        for (needle_idx, &needle) in needles.iter().enumerate() {
            let hit = RuleHit {
                tier,
                needle_idx,
                needle,
            };
            insert_best(&mut exact_raw, needle, hit);
            insert_best(&mut exact_compact, compact_alnum(needle), hit);
        }
    }
    (exact_raw, exact_compact)
}

fn compile_substr_automaton(substr_tiers: &[(RuleTier, &'static [&'static str])]) -> AcMatcher {
    let mut substr = AcMatcher::new();
    for &(tier, needles) in substr_tiers {
        for (needle_idx, &needle) in needles.iter().enumerate() {
            let hit = RuleHit {
                tier,
                needle_idx,
                needle,
            };
            substr.insert(needle.as_bytes(), hit, MatchKind::Raw);
            let needle_compact = compact_alnum(needle);
            substr.insert(needle_compact.as_bytes(), hit, MatchKind::Compact);
        }
    }
    substr.build_failures();
    substr
}

fn compact_alnum(input: &str) -> String {
    input.chars().filter(|ch| ch.is_alphanumeric()).collect()
}

fn compact_alnum_cow(input: &str) -> Cow<'_, str> {
    if input.chars().all(char::is_alphanumeric) {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(compact_alnum(input))
    }
}

fn for_each_ascii_token(input: &str, visit: &mut impl FnMut(&str)) {
    for token in input
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
    {
        visit(token);
    }
}

fn for_each_unicode_token(input: &str, visit: &mut impl FnMut(&str)) {
    let mut chars = input.chars().peekable();
    let mut prev: Option<char> = None;
    let mut current = String::new();
    while let Some(ch) = chars.next() {
        let next = chars.peek().copied();
        if !ch.is_alphanumeric() {
            flush_token(&mut current, visit);
            prev = Some(ch);
            continue;
        }
        let camel_break = prev.is_some_and(char::is_lowercase) && ch.is_uppercase();
        let acronym_break = prev.is_some_and(char::is_uppercase)
            && ch.is_uppercase()
            && next.is_some_and(char::is_lowercase);
        if camel_break || acronym_break {
            flush_token(&mut current, visit);
        }
        for lc in ch.to_lowercase() {
            current.push(lc);
        }
        prev = Some(ch);
    }
    flush_token(&mut current, visit);
}

fn flush_token(current: &mut String, visit: &mut impl FnMut(&str)) {
    if !current.is_empty() {
        visit(current.as_str());
        current.clear();
    }
}

fn find_edge(edges: &[(u8, usize)], byte: u8) -> Option<usize> {
    edges
        .iter()
        .find_map(|&(edge_byte, target)| (edge_byte == byte).then_some(target))
}

fn insert_best<K: Ord>(map: &mut BTreeMap<K, RuleHit>, key: K, hit: RuleHit) {
    map.entry(key)
        .and_modify(|existing| {
            if hit.is_better_than(*existing) {
                *existing = hit;
            }
        })
        .or_insert(hit);
}

fn better_hit(current: Option<RuleHit>, candidate: Option<RuleHit>) -> Option<RuleHit> {
    match (current, candidate) {
        (Some(a), Some(b)) => Some(if b.is_better_than(a) { b } else { a }),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}
