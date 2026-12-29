//! RAM Session Entity Dictionary backed by `aho-corasick` (microsecond O(n) scan, zero NLP deps).

pub mod declension;
pub mod morphology;

use std::borrow::Cow;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use zeroize::Zeroize;

use crate::domain::detectors::context::{is_left_boundary, is_right_boundary};
use crate::domain::error::RuPiiError;
use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

use morphology::{expand_org_variants, expand_person_variants};

/// One entity registered into a RAM session dictionary for declension-aware detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DictionaryEntity {
    pub kind: RuEntityKind,
    pub canonical: String,
    pub extra_aliases: Vec<String>,
}

struct PatternMeta {
    kind: RuEntityKind,
    canonical_key: String,
}

/// Builder that compiles Russian person/employee/patient/organization entities into a single
/// leftmost-longest `Aho-Corasick` automaton with automatic declension and initial expansion.
#[derive(Default)]
pub struct SessionDictionaryBuilder {
    patterns: Vec<String>,
    metas: Vec<PatternMeta>,
}

impl SessionDictionaryBuilder {
    /// Creates an empty session dictionary builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a person (`PersonName`, `EmployeeName`, or `PatientName`) with automatic
    /// Russian 6-case declension and initialism expansion (`Иванов И.И.`, `И. И. Иванову`, etc.).
    pub fn add_person(
        &mut self,
        kind: RuEntityKind,
        full_name: &str,
    ) -> Result<&mut Self, RuPiiError> {
        let variants = expand_person_variants(full_name);
        if variants.is_empty() {
            return Err(RuPiiError::EmptyDictionaryEntity);
        }
        let canonical_key = format!("{}:{}", kind.semantic_tag(), full_name.trim());
        for variant in variants {
            self.push_pattern(variant, kind, &canonical_key);
        }
        Ok(self)
    }

    /// Registers a Russian organization (`ООО`, `АО`, `ИП`, etc.) with automatic quote/form variants.
    pub fn add_organization(&mut self, org_name: &str) -> Result<&mut Self, RuPiiError> {
        let (kind, variants) = expand_org_variants(org_name);
        if variants.is_empty() {
            return Err(RuPiiError::EmptyDictionaryEntity);
        }
        let canonical_key = format!("{}:{}", kind.semantic_tag(), org_name.trim());
        for variant in variants {
            self.push_pattern(variant, kind, &canonical_key);
        }
        Ok(self)
    }

    /// Registers an entity with explicit extra aliases.
    pub fn add_entity(&mut self, entity: &DictionaryEntity) -> Result<&mut Self, RuPiiError> {
        let variants = if is_org_entity(entity.kind) {
            expand_org_variants(&entity.canonical).1
        } else {
            expand_person_variants(&entity.canonical)
        };
        if variants.is_empty() && entity.extra_aliases.is_empty() {
            return Err(RuPiiError::EmptyDictionaryEntity);
        }
        let canonical_key = format!("{}:{}", entity.kind.semantic_tag(), entity.canonical.trim());
        for variant in variants {
            self.push_pattern(variant, entity.kind, &canonical_key);
        }
        for alias in &entity.extra_aliases {
            let folded = crate::domain::detectors::context::fold_lower_ru(alias.trim());
            if !folded.is_empty() {
                self.push_pattern(folded, entity.kind, &canonical_key);
            }
        }
        Ok(self)
    }

    /// Compiles all registered variants into an immutable RAM [`SessionDictionary`].
    pub fn build(mut self) -> Result<SessionDictionary, RuPiiError> {
        let automaton = if self.patterns.is_empty() {
            None
        } else {
            let ac = AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&self.patterns)
                .map_err(|_| RuPiiError::AutomatonBuildFailed)?;
            Some(ac)
        };
        let pattern_count = self.patterns.len();
        for p in &mut self.patterns {
            p.zeroize();
        }
        Ok(SessionDictionary {
            automaton,
            metas: self.metas,
            pattern_count,
        })
    }

    fn push_pattern(&mut self, pattern: String, kind: RuEntityKind, canonical_key: &str) {
        if pattern.is_empty() {
            return;
        }
        self.patterns.push(pattern);
        self.metas.push(PatternMeta {
            kind,
            canonical_key: canonical_key.to_owned(),
        });
    }
}

/// Compiled RAM-only `Aho-Corasick` session dictionary for Russian entities.
pub struct SessionDictionary {
    automaton: Option<AhoCorasick>,
    metas: Vec<PatternMeta>,
    pattern_count: usize,
}

impl SessionDictionary {
    /// Creates an empty session dictionary (zero matches).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            automaton: None,
            metas: Vec::new(),
            pattern_count: 0,
        }
    }

    /// Number of compiled inflected patterns held in RAM.
    #[must_use]
    pub const fn pattern_count(&self) -> usize {
        self.pattern_count
    }

    /// Scans `text` in linear time and returns boundary-verified matches mapped back to exact
    /// original UTF-8 byte offsets, carrying canonical keys for session-scoped referential integrity.
    #[must_use]
    pub fn find_matches(&self, text: &str) -> Vec<DetectedRuSpan> {
        let Some(ac) = &self.automaton else {
            return Vec::new();
        };
        if text.is_empty() {
            return Vec::new();
        }
        let (folded, offset_mode) = fold_for_scan(text);
        let folded_str: &str = &folded;
        let mut matches = ac.find_iter(folded_str).peekable();
        if matches.peek().is_none() {
            return Vec::new();
        }

        let byte_map = match offset_mode {
            OffsetMode::Exact => None,
            OffsetMode::Mapped => Some(build_byte_map(text, folded_str.len())),
        };
        let mut out = Vec::new();
        for mat in matches {
            let (orig_start, orig_end) = match &byte_map {
                None => (mat.start(), mat.end()),
                Some(map) => {
                    let (Some(&start), Some(&end)) = (map.get(mat.start()), map.get(mat.end()))
                    else {
                        continue;
                    };
                    (start, end)
                }
            };
            if !is_left_boundary(text, orig_start) || !is_right_boundary(text, orig_end) {
                continue;
            }
            if let Some(meta) = self.metas.get(mat.pattern().as_usize()) {
                out.push(DetectedRuSpan {
                    start: orig_start,
                    end: orig_end,
                    kind: meta.kind,
                    basis: DetectionBasis::SessionDictionary,
                    canonical_key: Some(meta.canonical_key.clone()),
                });
            }
        }
        out
    }
}

impl Drop for SessionDictionary {
    fn drop(&mut self) {
        for meta in &mut self.metas {
            meta.canonical_key.zeroize();
        }
    }
}

impl std::fmt::Debug for SessionDictionary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDictionary")
            .field("pattern_count", &self.pattern_count)
            .finish_non_exhaustive()
    }
}

fn is_org_entity(kind: RuEntityKind) -> bool {
    match kind {
        RuEntityKind::OrgOoo
        | RuEntityKind::OrgAo
        | RuEntityKind::OrgIp
        | RuEntityKind::OrgOther => true,
        RuEntityKind::InnPerson
        | RuEntityKind::InnOrg
        | RuEntityKind::Snils
        | RuEntityKind::Ogrn
        | RuEntityKind::Ogrnip
        | RuEntityKind::Kpp
        | RuEntityKind::Bik
        | RuEntityKind::BankAccountSettlement
        | RuEntityKind::BankAccountCorrespondent
        | RuEntityKind::BankCardMir
        | RuEntityKind::BankCardVisa
        | RuEntityKind::BankCardMastercard
        | RuEntityKind::PassportRf
        | RuEntityKind::PassportDeptCode
        | RuEntityKind::PhoneRf
        | RuEntityKind::OmsPolicy
        | RuEntityKind::CadastralNumber
        | RuEntityKind::PersonName
        | RuEntityKind::EmployeeName
        | RuEntityKind::PatientName
        | RuEntityKind::AddressRf
        | RuEntityKind::NetworkAddress
        | RuEntityKind::IdentityDocument
        | RuEntityKind::BirthDate => false,
    }
}

/// Whether folded UTF-8 byte offsets equal original byte offsets 1-to-1 or require a map.
enum OffsetMode {
    Exact,
    Mapped,
}

fn fast_fold_char(ch: char) -> Option<char> {
    if ch.is_ascii() {
        return Some(ch.to_ascii_lowercase());
    }
    if matches!(ch, 'а'..='я') {
        return Some(ch);
    }
    if matches!(ch, 'А'..='Я') {
        return char::from_u32(u32::from(ch) + 0x20);
    }
    matches!(ch, 'Ё' | 'ё').then_some('е')
}

/// Folds `text` to lowercase (`ё -> е`) lazily without allocating a byte map on the hot path.
fn fold_for_scan(text: &str) -> (Cow<'_, str>, OffsetMode) {
    let mut folded: Option<String> = None;
    let mut mode = OffsetMode::Exact;
    let mut copied = 0usize;

    for (idx, ch) in text.char_indices() {
        let fast = fast_fold_char(ch);
        if fast == Some(ch) {
            continue;
        }
        if fast.is_none() {
            let mut lower = ch.to_lowercase();
            if matches!(
                (lower.next(), lower.next()),
                (Some(first), None) if first == ch && first != 'ё'
            ) {
                continue;
            }
        }
        let buf = folded.get_or_insert_with(|| String::with_capacity(text.len()));
        if let Some(chunk) = text.get(copied..idx) {
            buf.push_str(chunk);
        }
        match fast {
            Some(mapped) => buf.push(mapped),
            None => {
                if !emit_unicode_fold(ch, |mapped| buf.push(mapped)) {
                    mode = OffsetMode::Mapped;
                }
            }
        }
        copied = idx + ch.len_utf8();
    }

    match folded {
        None => (Cow::Borrowed(text), OffsetMode::Exact),
        Some(mut buf) => {
            if let Some(tail) = text.get(copied..) {
                buf.push_str(tail);
            }
            (Cow::Owned(buf), mode)
        }
    }
}

fn emit_unicode_fold(ch: char, mut emit: impl FnMut(char)) -> bool {
    let mut count = 0usize;
    let mut emitted_len = 0usize;
    for lower in ch.to_lowercase() {
        let mapped = if lower == 'ё' { 'е' } else { lower };
        count += 1;
        emitted_len += mapped.len_utf8();
        emit(mapped);
    }
    count == 1 && emitted_len == ch.len_utf8()
}

/// Lazily maps folded byte offsets back to `text` when length-changing Unicode folding matched.
fn build_byte_map(text: &str, folded_len: usize) -> Vec<usize> {
    let mut map = Vec::with_capacity(folded_len + 1);
    for (orig_idx, ch) in text.char_indices() {
        let mut push_orig = |mapped: char| map.resize(map.len() + mapped.len_utf8(), orig_idx);
        match fast_fold_char(ch) {
            Some(mapped) => push_orig(mapped),
            None => {
                let _ = emit_unicode_fold(ch, push_orig);
            }
        }
    }
    map.push(text.len());
    map
}
