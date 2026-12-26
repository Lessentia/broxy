use super::{TaintState, WordKind, WordValue};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Binding {
    word: WordValue,
    exported: bool,
}

#[derive(PartialEq, Eq)]
enum KindUpdate {
    Keep,
    DegradeToUnknown,
}

struct BindingUpdate {
    kind: KindUpdate,
    taint: TaintState,
    exported: bool,
}

/// Variable bindings at one point in the Bash control flow.
#[derive(Debug, Default, Clone)]
pub struct TaintEnv {
    bindings: Arc<HashMap<String, Binding>>,
}

impl TaintEnv {
    /// Records a literal or unresolved assignment from an external caller.
    pub fn assign(&mut self, name: String, value: Option<String>, tainted: bool, exported: bool) {
        let kind = value.map_or(WordKind::Unknown, WordKind::Literal);
        self.bind(
            name,
            WordValue {
                kind,
                taint: TaintState::Clean.including(tainted),
            },
            exported,
        );
    }

    pub(in crate::domain) fn bind(&mut self, name: String, word: WordValue, exported: bool) {
        if let Some(existing) = self.bindings.get(&name)
            && existing.word == word
            && (!exported || existing.exported)
        {
            return;
        }
        let binding = Arc::make_mut(&mut self.bindings).entry(name).or_default();
        binding.word = word;
        binding.exported |= exported;
    }

    pub(in crate::domain) fn child_environment(&self) -> Self {
        if self
            .bindings
            .values()
            .all(|b| b.exported || b.word.kind == WordKind::Unknown)
        {
            return self.clone();
        }
        let mut child = self.clone();
        for binding in Arc::make_mut(&mut child.bindings)
            .values_mut()
            .filter(|b| !b.exported)
        {
            binding.word.kind = WordKind::Unknown;
        }
        child
    }

    /// Marks an existing or inherited variable for export.
    pub fn mark_exported(&mut self, name: &str) {
        if self.bindings.get(name).is_some_and(|b| b.exported) {
            return;
        }
        Arc::make_mut(&mut self.bindings)
            .entry(name.to_owned())
            .or_insert_with(|| Binding {
                word: WordValue::implicit(name),
                exported: true,
            })
            .exported = true;
    }

    /// Merges both possible executions, retaining possible taint on either path.
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        if Arc::ptr_eq(&self.bindings, &other.bindings) {
            return self.clone();
        }
        let (base, delta) = if other.bindings.len() > self.bindings.len() {
            (other, self)
        } else {
            (self, other)
        };
        let mut joined = base.clone();
        for (name, left) in base.bindings.as_ref() {
            if let Some(update) = binding_join_update(name, left, delta.bindings.get(name))
                && let Some(slot) = Arc::make_mut(&mut joined.bindings).get_mut(name)
            {
                if update.kind == KindUpdate::DegradeToUnknown {
                    slot.word.kind = WordKind::Unknown;
                }
                slot.word.taint = update.taint;
                slot.exported = update.exported;
            }
        }
        for (name, right) in delta.bindings.as_ref() {
            if !base.bindings.contains_key(name) {
                let merged = Binding {
                    word: WordValue::implicit(name).join(&right.word),
                    exported: right.exported,
                };
                Arc::make_mut(&mut joined.bindings).insert(name.clone(), merged);
            }
        }
        joined
    }

    pub(super) fn lookup(&self, name: &str) -> WordValue {
        self.bindings
            .get(name)
            .map_or_else(|| WordValue::implicit(name), |b| b.word.clone())
    }

    #[must_use]
    pub fn get_value(&self, name: &str) -> Option<&str> {
        self.bindings.get(name)?.word.kind.literal()
    }

    #[must_use]
    pub fn is_var_tainted(&self, name: &str) -> bool {
        self.bindings
            .get(name)
            .is_some_and(|b| b.word.taint == TaintState::Tainted)
    }

    #[must_use]
    pub fn has_any_tainted(&self) -> bool {
        self.bindings
            .values()
            .any(|b| b.word.taint == TaintState::Tainted)
    }

    #[must_use]
    pub fn has_exported_tainted(&self) -> bool {
        self.bindings
            .values()
            .any(|b| b.exported && b.word.taint == TaintState::Tainted)
    }

    #[must_use]
    pub fn is_exported(&self, name: &str) -> bool {
        self.bindings.get(name).is_some_and(|b| b.exported)
    }
}

fn binding_join_update(
    name: &str,
    left: &Binding,
    right: Option<&Binding>,
) -> Option<BindingUpdate> {
    let (other_kind_matches, other_taint, other_exported) = match right {
        Some(other) if other == left => return None,
        Some(other) => (
            left.word.kind == other.word.kind,
            other.word.taint,
            other.exported,
        ),
        None => (
            left.word.kind == WordValue::implicit(name).kind,
            TaintState::Clean,
            false,
        ),
    };
    let degrade_kind = !other_kind_matches && left.word.kind != WordKind::Unknown;
    let taint = left
        .word
        .taint
        .including(other_taint == TaintState::Tainted);
    let exported = left.exported || other_exported;
    if !degrade_kind && taint == left.word.taint && exported == left.exported {
        return None;
    }
    Some(BindingUpdate {
        kind: if degrade_kind {
            KindUpdate::DegradeToUnknown
        } else {
            KindUpdate::Keep
        },
        taint,
        exported,
    })
}

#[cfg(test)]
mod tests;
